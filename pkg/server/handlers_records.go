package server

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/vigolium/vigolium/pkg/burpbridge"
	"github.com/vigolium/vigolium/pkg/database"
	"go.uber.org/zap"
)

// HandleListRecords handles GET /api/http-records
func (h *Handlers) HandleListRecords(c fiber.Ctx) error {
	if h.db == nil {
		return respondError(c, fiber.StatusServiceUnavailable, ErrDatabaseRequired)
	}

	projectUUID := getProjectUUID(c)
	filters := database.QueryFilters{
		ProjectUUID: projectUUID,
	}

	// Domain / host
	if domain := c.Query("domain"); domain != "" {
		filters.HostPattern = domain
	}

	// Status codes (comma-separated)
	if sc := c.Query("status_code"); sc != "" {
		for _, s := range strings.Split(sc, ",") {
			code, err := strconv.Atoi(strings.TrimSpace(s))
			if err == nil {
				filters.StatusCodes = append(filters.StatusCodes, code)
			}
		}
	}

	// Content type
	if ct := c.Query("content_type"); ct != "" {
		filters.ContentType = ct
	}

	// Methods (comma-separated)
	if m := c.Query("method"); m != "" {
		for _, method := range strings.Split(m, ",") {
			method = strings.TrimSpace(strings.ToUpper(method))
			if method != "" {
				filters.Methods = append(filters.Methods, method)
			}
		}
	}

	// Path
	if p := c.Query("path"); p != "" {
		filters.PathPattern = p
	}

	// Search
	if s := c.Query("search"); s != "" {
		filters.SearchTerm = s
	}

	// Source
	if src := c.Query("source"); src != "" {
		filters.Source = src
	}

	// Risk score
	if minRisk := c.Query("min_risk"); minRisk != "" {
		if v, err := strconv.Atoi(minRisk); err == nil {
			filters.MinRiskScore = v
		}
	}

	// Attack-surface score
	if minSurface := c.Query("min_surface"); minSurface != "" {
		if v, err := strconv.Atoi(minSurface); err == nil {
			filters.MinSurfaceScore = v
		}
	}

	// Remark (single or comma-separated for AND filtering)
	if remark := c.Query("remark"); remark != "" {
		if strings.Contains(remark, ",") {
			for _, r := range strings.Split(remark, ",") {
				r = strings.TrimSpace(r)
				if r != "" {
					filters.Remarks = append(filters.Remarks, r)
				}
			}
		} else {
			filters.Remark = remark
		}
	}

	// Sorting
	if sort := c.Query("sort"); sort != "" {
		filters.SortBy = sort
	}
	if order := c.Query("order"); strings.EqualFold(order, "asc") {
		filters.SortAsc = true
	}

	// Pagination
	limit := 50
	if l := c.Query("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 {
			limit = v
		}
	}
	if limit > 500 {
		limit = 500
	}
	filters.Limit = limit

	if o := c.Query("offset"); o != "" {
		if v, err := strconv.Atoi(o); err == nil && v >= 0 {
			filters.Offset = v
		}
	}

	bridgeEnabled := h.config.BurpBridgeURL != "" && burpbridge.Eligible(filters)
	fetchFilters := filters
	if bridgeEnabled {
		fetchFilters.Offset = 0
		fetchFilters.Limit = filters.Offset + filters.Limit
	}
	// Excluding raw_* keeps the list payload small. HTTPRecord.MarshalJSON
	// derives request_body/response_body/request_headers/response_headers from
	// raw_request/raw_response, so dropping those columns implicitly drops the
	// derived fields too. Detail endpoints select raw_* and get the full view.
	qb := database.NewQueryBuilder(h.readerDB(), fetchFilters).OmitBodies()

	var records []*database.HTTPRecord
	ctx := c.Context()
	if err := retryRead(ctx, func() error {
		records = nil
		return qb.BuildRecordsQuery().Scan(ctx, &records)
	}); err != nil {
		return respondQueryError(c, err)
	}

	// A discarded count error reported total=0 while rows were returned, which
	// also made HasMore compute false — so a paging client stopped at the first
	// page and a dashboard showed "0 records" above a populated table. Say the
	// count is unavailable instead of asserting a wrong one.
	total, countErr := qb.CountForPage(ctx, len(records))
	if countErr != nil {
		zap.L().Warn("record count failed; total reported as unavailable", zap.Error(countErr))
		total = 0 // keeps the merge arithmetic below sane; resolved at the response
	}
	if bridgeEnabled {
		client, clientErr := burpbridge.New(h.config.BurpBridgeURL)
		var live burpbridge.Result
		if clientErr == nil {
			live, clientErr = client.Query(ctx, burpbridge.QueryFromFilters(fetchFilters, false))
		}
		if clientErr != nil {
			c.Set("X-Vigolium-Burp-Bridge", "unavailable")
			zap.L().Warn("bridge traffic unavailable; returning database records only", zap.Error(clientErr))
		} else {
			c.Set("X-Vigolium-Burp-Bridge", "connected")
			// Which vendor answered, for a client that wants to label the
			// merged rows without inspecting each one. The header name stays
			// Burp-spelled: it is a protocol marker existing consumers key off,
			// not a provenance label.
			c.Set("X-Vigolium-Bridge-Source", live.Source)
		}
		// Mirrors the CLI path: Eligible admitted every bridge vendor because the
		// answering one was not yet known, so a ?source naming the other vendor
		// discards the live set.
		live = live.FilterBySource(filters.Source)
		records, total = burpbridge.MergePage(
			records,
			live.Records,
			total,
			live.Total,
			filters.Offset,
			filters.Limit,
			filters.SortBy,
			filters.SortAsc,
		)
	}

	// With no trustworthy count, report total as -1 ("unknown") rather than the
	// fabricated 0 a discarded error used to produce, and fall back to page
	// fullness for HasMore so a paging client still advances instead of stopping
	// dead on the first page.
	hasMore := int64(filters.Offset+len(records)) < total
	if countErr != nil {
		total, hasMore = -1, filters.Limit > 0 && len(records) >= filters.Limit
	}

	return respondList(c, PaginatedResponse{
		ProjectUUID: projectUUID,
		Data:        records,
		Total:       total,
		Limit:       filters.Limit,
		Offset:      filters.Offset,
		HasMore:     hasMore,
	})
}

// HandleDeleteRecord handles DELETE /api/http-records/:uuid — deletes a single HTTP record by UUID.
func (h *Handlers) HandleDeleteRecord(c fiber.Ctx) error {
	if h.db == nil {
		return respondError(c, fiber.StatusServiceUnavailable, ErrDatabaseRequired)
	}

	uuid := c.Params("uuid")
	if uuid == "" {
		return respondErrorMsg(c, fiber.StatusBadRequest, "missing uuid parameter")
	}

	// Verify the record exists and belongs to the request's project. Only the
	// project is needed, so don't load the record's body to delete it.
	recProject, err := h.repo.RecordProjectUUID(c.Context(), uuid)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return respondError(c, fiber.StatusNotFound, ErrRecordNotFound)
		}
		return respondError(c, fiber.StatusInternalServerError, fmt.Errorf("failed to retrieve record: %w", err))
	}
	if !inRequestProject(c, recProject) {
		return respondError(c, fiber.StatusNotFound, ErrRecordNotFound)
	}

	if err := h.repo.DeleteRecord(c.Context(), uuid); err != nil {
		return respondError(c, fiber.StatusInternalServerError, fmt.Errorf("failed to delete record: %w", err))
	}

	return c.JSON(fiber.Map{
		"message": "HTTP record deleted",
		"uuid":    uuid,
	})
}

// HandleGetRecord handles GET /api/http-records/:uuid — returns a single HTTP record with full blob fields.
func (h *Handlers) HandleGetRecord(c fiber.Ctx) error {
	if h.db == nil {
		return respondError(c, fiber.StatusServiceUnavailable, ErrDatabaseRequired)
	}

	uuid := c.Params("uuid")
	if uuid == "" {
		return respondErrorMsg(c, fiber.StatusBadRequest, "missing uuid parameter")
	}
	if burpbridge.IsBridgeUUID(uuid) {
		if h.config.BurpBridgeURL == "" {
			return respondError(c, fiber.StatusNotFound, ErrRecordNotFound)
		}
		client, err := burpbridge.New(h.config.BurpBridgeURL)
		if err != nil {
			return respondError(c, fiber.StatusBadGateway, err)
		}
		record, err := client.Inspect(c.Context(), uuid, getProjectUUID(c))
		if err != nil {
			return respondError(c, fiber.StatusBadGateway, err)
		}
		return c.JSON(record)
	}

	record, err := h.repo.GetRecordByUUID(c.Context(), uuid)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return respondError(c, fiber.StatusNotFound, ErrRecordNotFound)
		}
		return respondError(c, fiber.StatusInternalServerError, fmt.Errorf("failed to retrieve record: %w", err))
	}
	if !inRequestProject(c, record.ProjectUUID) {
		return respondError(c, fiber.StatusNotFound, ErrRecordNotFound)
	}

	return c.JSON(record)
}

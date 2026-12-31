package server

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/vigolium/vigolium/pkg/database"
)

// --- Schema introspection ---

// HandleListDBTables returns the database tables with row counts.
// GET /api/db/tables
//
// Counts follow the read rules of the records endpoint: a table with a
// project_uuid column counts the request project's rows (project_scoped), and
// all_projects=true (admin only) counts every project's. A table without one
// (users, projects, …) is admin-only to read, so it is listed — with its
// whole-store count — for admins only.
func (h *Handlers) HandleListDBTables(c fiber.Ctx) error {
	admin := isAdminRequest(c)
	allProjects := c.Query("all_projects", "false") == "true"
	if allProjects && !admin {
		return respondErrorMsg(c, fiber.StatusForbidden, "all_projects requires the admin role")
	}
	projectUUID := getProjectUUID(c)
	if allProjects {
		projectUUID = ""
	}
	tables, err := database.ListTablesWithProjectCounts(c.Context(), h.db, projectUUID, !admin)
	if err != nil {
		return respondError(c, fiber.StatusInternalServerError, fmt.Errorf("failed to list tables: %w", err))
	}
	return respondBespokeListScoped(c, fiber.Map{
		"tables": tables,
		"total":  len(tables),
	}, PaginatedResponse{Data: tables, Total: int64(len(tables))}, nil, !allProjects)
}

// HandleListDBTableColumns returns column metadata for a specific table.
// GET /api/db/tables/:table/columns
func (h *Handlers) HandleListDBTableColumns(c fiber.Ctx) error {
	tableName := c.Params("table")
	if err := database.ValidateTableName(c.Context(), h.db, tableName); err != nil {
		return respondError(c, fiber.StatusNotFound, err)
	}

	columns, err := database.ListColumns(c.Context(), h.db, tableName)
	if err != nil {
		return respondError(c, fiber.StatusInternalServerError, fmt.Errorf("failed to list columns: %w", err))
	}

	pk, _ := database.DetectPrimaryKey(c.Context(), h.db, tableName)

	return respondBespokeList(c, fiber.Map{
		"table":       tableName,
		"columns":     columns,
		"primary_key": pk.Columns,
		"total":       len(columns),
	}, PaginatedResponse{Data: columns, Total: int64(len(columns))}, fiber.Map{
		"table":       tableName,
		"primary_key": pk.Columns,
	})
}

// --- Generic CRUD ---

// HandleListDBRecords returns paginated, filtered records from any table.
// GET /api/db/tables/:table/records
func (h *Handlers) HandleListDBRecords(c fiber.Ctx) error {
	tableName := c.Params("table")

	opts, err := parseGenericQueryOptions(c)
	if err != nil {
		return respondError(c, fiber.StatusBadRequest, err)
	}

	// Project scoping: a table with a project_uuid column is filtered
	// to the request's project; all_projects=true lifts that for admins only.
	// A table without one (users, projects, finding_records, …) is admin-only.
	scoped, err := h.tableProjectScoped(c, tableName)
	if err != nil {
		return respondError(c, fiber.StatusNotFound, err)
	}
	projectScopedFilter := false
	admin := isAdminRequest(c)
	if !scoped && !admin {
		return respondErrorMsg(c, fiber.StatusForbidden, "table is not project-scoped; admin only")
	}
	if scoped {
		allProjects := c.Query("all_projects", "false") == "true"
		if allProjects && !admin {
			return respondErrorMsg(c, fiber.StatusForbidden, "all_projects requires the admin role")
		}
		if !allProjects {
			projectScopedFilter = true
			opts.Filters = append(opts.Filters, database.GenericFilter{
				Column:   "project_uuid",
				Operator: "eq",
				Value:    getProjectUUID(c),
			})
		}
	}

	records, columns, total, err := database.QueryGenericTableFiltered(c.Context(), h.db, tableName, opts)
	if err != nil {
		status := fiber.StatusInternalServerError
		switch {
		case errors.Is(err, database.ErrTableNotFound):
			status = fiber.StatusNotFound
		case errors.Is(err, database.ErrInvalidColumn), errors.Is(err, database.ErrInvalidFilterOperator),
			errors.Is(err, database.ErrRedactedColumn):
			status = fiber.StatusBadRequest
		}
		return respondError(c, status, err)
	}

	return respondBespokeListScoped(c, fiber.Map{
		"table":   tableName,
		"total":   total,
		"limit":   opts.Limit,
		"offset":  opts.Offset,
		"columns": columns,
		"records": records,
	}, PaginatedResponse{
		Data:   records,
		Total:  int64(total),
		Limit:  opts.Limit,
		Offset: opts.Offset,
	}, fiber.Map{
		"table":   tableName,
		"columns": columns,
	}, projectScopedFilter)
}

// HandleGetDBRecord returns a single record by primary key.
// GET /api/db/tables/:table/records/:id
func (h *Handlers) HandleGetDBRecord(c fiber.Ctx) error {
	tableName := c.Params("table")
	pkValue := c.Params("id")

	scoped, err := h.tableProjectScoped(c, tableName)
	if err != nil {
		return respondError(c, fiber.StatusNotFound, err)
	}
	if !scoped && !isAdminRequest(c) {
		return respondErrorMsg(c, fiber.StatusForbidden, "table is not project-scoped; admin only")
	}

	record, err := database.GetGenericRecord(c.Context(), h.db, tableName, pkValue)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return respondErrorMsg(c, fiber.StatusNotFound, "record not found")
		}
		status := fiber.StatusInternalServerError
		if errors.Is(err, database.ErrTableNotFound) || errors.Is(err, database.ErrCompositePKUnsupported) {
			status = fiber.StatusBadRequest
		}
		return respondError(c, status, err)
	}
	// A record from another project is "not found", never 403: cross-project
	// existence must not leak.
	if scoped && !inRequestProject(c, fmt.Sprint(record["project_uuid"])) {
		return respondErrorMsg(c, fiber.StatusNotFound, "record not found")
	}

	return c.JSON(fiber.Map{
		"table":  tableName,
		"record": record,
	})
}

// HandleCreateDBRecord inserts a new record into a table.
// POST /api/db/tables/:table/records
func (h *Handlers) HandleCreateDBRecord(c fiber.Ctx) error {
	tableName := c.Params("table")

	var fields map[string]interface{}
	if err := c.Bind().JSON(&fields); err != nil {
		return respondError(c, fiber.StatusBadRequest, fmt.Errorf("invalid JSON body: %w", err))
	}

	// A JSON null binds without error and leaves the map nil.
	if fields == nil {
		return respondErrorMsg(c, fiber.StatusBadRequest, "invalid JSON body: want an object")
	}

	// Auto-inject project_uuid for project-scoped tables
	if scoped, err := h.tableProjectScoped(c, tableName); err != nil {
		return respondError(c, fiber.StatusNotFound, err)
	} else if scoped {
		if _, ok := fields["project_uuid"]; !ok {
			fields["project_uuid"] = getProjectUUID(c)
		}
	}

	if err := database.InsertGenericRecord(c.Context(), h.db, tableName, fields); err != nil {
		status := fiber.StatusInternalServerError
		if errors.Is(err, database.ErrInvalidColumn) || errors.Is(err, database.ErrNoValidFields) {
			status = fiber.StatusBadRequest
		}
		return respondError(c, status, err)
	}

	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"table":   tableName,
		"message": "record created",
	})
}

// HandleUpdateDBRecord updates fields on an existing record.
// PUT /api/db/tables/:table/records/:id
//
// A record of a project-scoped table must belong to the request's project: a
// record of another project is 404, as on GET, and project_uuid cannot be
// changed to move it into another project.
func (h *Handlers) HandleUpdateDBRecord(c fiber.Ctx) error {
	tableName := c.Params("table")
	pkValue := c.Params("id")

	var fields map[string]interface{}
	if err := c.Bind().JSON(&fields); err != nil {
		return respondError(c, fiber.StatusBadRequest, fmt.Errorf("invalid JSON body: %w", err))
	}

	scoped, err := h.tableProjectScoped(c, tableName)
	if err != nil {
		return respondError(c, fiber.StatusNotFound, err)
	}
	projectUUID := ""
	if scoped {
		projectUUID = getProjectUUID(c)
		if v, ok := fields["project_uuid"]; ok && fmt.Sprint(v) != projectUUID {
			return respondErrorMsg(c, fiber.StatusBadRequest,
				"project_uuid cannot be changed: a record stays in the request's project")
		}
	}

	if err := database.UpdateGenericRecordInProject(c.Context(), h.db, tableName, pkValue, projectUUID, fields); err != nil {
		return respondGenericWriteError(c, err)
	}

	return c.JSON(fiber.Map{
		"table":   tableName,
		"id":      pkValue,
		"message": "record updated",
	})
}

// HandleDeleteDBRecord deletes a record by primary key.
// DELETE /api/db/tables/:table/records/:id
//
// A record of a project-scoped table must belong to the request's project: a
// record of another project is 404, as on GET.
func (h *Handlers) HandleDeleteDBRecord(c fiber.Ctx) error {
	tableName := c.Params("table")
	pkValue := c.Params("id")

	scoped, err := h.tableProjectScoped(c, tableName)
	if err != nil {
		return respondError(c, fiber.StatusNotFound, err)
	}
	projectUUID := ""
	if scoped {
		projectUUID = getProjectUUID(c)
	}

	if err := database.DeleteGenericRecordInProject(c.Context(), h.db, tableName, pkValue, projectUUID); err != nil {
		return respondGenericWriteError(c, err)
	}

	return c.JSON(fiber.Map{
		"table":   tableName,
		"id":      pkValue,
		"message": "record deleted",
	})
}

// respondGenericWriteError maps a generic-table update/delete error to its
// status: a missing record (or one in another project) is 404, a request the
// table cannot serve (unknown table or column, composite primary key, a
// primary-key or empty update) is 400, anything else 500.
func respondGenericWriteError(c fiber.Ctx, err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return respondErrorMsg(c, fiber.StatusNotFound, "record not found")
	}
	status := fiber.StatusInternalServerError
	if errors.Is(err, database.ErrTableNotFound) || errors.Is(err, database.ErrCompositePKUnsupported) ||
		errors.Is(err, database.ErrInvalidColumn) || errors.Is(err, database.ErrImmutablePrimaryKey) ||
		errors.Is(err, database.ErrNoValidFields) {
		status = fiber.StatusBadRequest
	}
	return respondError(c, status, err)
}

// --- Helpers ---

// parseGenericQueryOptions extracts GenericQueryOptions from query parameters.
func parseGenericQueryOptions(c fiber.Ctx) (database.GenericQueryOptions, error) {
	opts := database.GenericQueryOptions{
		Limit:  100,
		Offset: 0,
	}

	if v := c.Query("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return opts, err
		}
		opts.Limit = n
	}

	if v := c.Query("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return opts, err
		}
		opts.Offset = n
	}

	if v := c.Query("sort"); v != "" {
		opts.SortBy = v
	}

	if v := c.Query("order"); v != "" {
		opts.SortAsc = strings.EqualFold(v, "asc")
	}

	if v := c.Query("columns"); v != "" {
		opts.Columns = strings.Split(v, ",")
		for i := range opts.Columns {
			opts.Columns[i] = strings.TrimSpace(opts.Columns[i])
		}
	}

	if v := c.Query("search"); v != "" {
		opts.SearchTerm = v
	}

	if v := c.Query("truncate"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return opts, err
		}
		opts.Truncate = n
	}

	// Parse filter.* query params
	// Supported forms: filter.column=value, filter.column__op=value
	queries := c.Queries()
	for key, val := range queries {
		if !strings.HasPrefix(key, "filter.") {
			continue
		}
		rest := strings.TrimPrefix(key, "filter.")

		var column, operator string
		if idx := strings.LastIndex(rest, "__"); idx > 0 {
			column = rest[:idx]
			operator = rest[idx+2:]
		} else {
			column = rest
			operator = "eq"
		}

		opts.Filters = append(opts.Filters, database.GenericFilter{
			Column:   column,
			Operator: operator,
			Value:    val,
		})
	}

	return opts, nil
}

// tableProjectScoped reports whether tableName has a project_uuid column, by
// introspection rather than a hand-kept list: the list missed every
// table added after it (host_observations, …), and those were served across
// projects. An unknown table is an error.
func (h *Handlers) tableProjectScoped(c fiber.Ctx, tableName string) (bool, error) {
	if err := database.ValidateTableName(c.Context(), h.db, tableName); err != nil {
		return false, err
	}
	cols, err := database.ListColumns(c.Context(), h.db, tableName)
	if err != nil {
		return false, err
	}
	for _, col := range cols {
		if strings.EqualFold(col.Name, "project_uuid") {
			return true, nil
		}
	}
	return false, nil
}

// isAdminRequest reports whether the caller holds the admin role. With auth
// disabled (--no-auth) there is no user and every caller is the operator of
// a local server, treated as admin — the same rule RoleGuard applies.
func isAdminRequest(c fiber.Ctx) bool {
	user := getAuthUser(c)
	return user == nil || user.Role == RoleAdmin
}

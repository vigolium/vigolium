package httpmsg

import (
	"fmt"
	"strconv"
	"strings"
)

// Insertion point identity.
//
// A point's Name is the plain parameter name: what a payload is built around
// and what a person reads. It is not unique — `?id=1&id=2`, a query `id` and a
// body `id`, or the same JSON key at two depths all share it. Anything that
// keys, stores or looks points up uses the identity instead:
//
//	TYPE:locator[#n]
//
// TYPE is the point's InsertionPointType.String() (URL_PARAM, BODY_PARAM,
// JSON_PARAM, HEADER, ...). The locator is the name, except for a JSON body
// value, whose locator is its dotted path (JSON_PARAM:user.address.id). #n,
// from 2, marks the n-th point of the set sharing TYPE:locator, in request
// order (URL_PARAM:id#2 is the second `id` in the query). The first occurrence
// carries no suffix, so a point whose name is unique keeps the TYPE:name
// spelling it always had.
//
// The identity is assigned when the factory builds a request's set
// (CreateAllInsertionPoints, CreateInsertionPoints), so it is the same for
// every parse of the same request: nested and opt-in points are appended after
// the plain ones, which never renumbers a plain point.

// pointIdentity carries the identity the factory assigned. Embedded by every
// point type the factory builds.
type pointIdentity struct{ id string }

// PointID returns the identity assigned when the point was built as part of a
// request's set, "" for a point built on its own (PointID the function then
// derives TYPE:locator).
func (p *pointIdentity) PointID() string { return p.id }

func (p *pointIdentity) setPointID(id string) { p.id = id }

// identifiedPoint is implemented by points that carry (or delegate) an
// identity; a wrapper outside this package implements it to forward its base
// point's identity.
type identifiedPoint interface{ PointID() string }

type assignablePoint interface{ setPointID(string) }

// PointID returns ip's identity (TYPE:locator[#n], see above): the one assigned
// when its set was built, else TYPE:locator. "" for a nil point.
func PointID(ip InsertionPoint) string {
	if ip == nil {
		return ""
	}
	if p, ok := ip.(identifiedPoint); ok {
		if id := p.PointID(); id != "" {
			return id
		}
	}
	return ip.Type().String() + ":" + pointLocator(ip)
}

// PointLocator returns the part of id after TYPE: (the locator and any #n),
// or id itself when it has no TYPE: prefix.
func PointLocator(id string) string {
	if _, loc, ok := strings.Cut(id, ":"); ok {
		return loc
	}
	return id
}

// pointLocator is the un-numbered locator of ip: a JSON body value's dotted
// path, else its name.
func pointLocator(ip InsertionPoint) string {
	if p, ok := ip.(*ParameterInsertionPoint); ok && p.insertionType == INS_PARAM_JSON {
		if path := p.parameter.Metadata(); path != "" {
			return path
		}
	}
	return ip.Name()
}

// foldPointID is the comparison form of an identity: header names are
// case-insensitive, every other locator exact.
func foldPointID(t InsertionPointType, id string) string {
	if t == INS_HEADER {
		return strings.ToLower(id)
	}
	return id
}

// assignPointIDs numbers every point of one request's set (see above). Called
// on the final, ordered set; the stable priority sort keeps request order
// within a type, so occurrence numbers follow the request.
func assignPointIDs(points []InsertionPoint) {
	used := make(map[string]bool, len(points))
	seen := make(map[string]int, len(points))
	for _, ip := range points {
		a, ok := ip.(assignablePoint)
		if !ok || ip == nil {
			continue
		}
		t := ip.Type()
		base := t.String() + ":" + pointLocator(ip)
		key := foldPointID(t, base)
		seen[key]++
		n := seen[key]
		id := base
		if n > 1 {
			id = base + "#" + strconv.Itoa(n)
		}
		// A literal name that already reads like an occurrence ("a#2") must
		// not collide with a later numbered one.
		for used[foldPointID(t, id)] {
			n++
			seen[key] = n
			id = base + "#" + strconv.Itoa(n)
		}
		used[foldPointID(t, id)] = true
		a.setPointID(id)
	}
}

// AmbiguousPointError is returned when a point spelling matches more than one
// point; Candidates are the identities that would select each one.
type AmbiguousPointError struct {
	Spec       string
	Candidates []string
}

func (e *AmbiguousPointError) Error() string {
	return fmt.Sprintf("insertion point %q is ambiguous: it matches %s; name one by its identity",
		e.Spec, strings.Join(e.Candidates, ", "))
}

// ResolveInsertionPoint returns the point in ips that typeName and name select.
// typeName is an InsertionPointType.String() value matched case-insensitively,
// or "" for any type. name is either a point's identity locator (id, id#2,
// user.address.id) or its plain name; header names compare case-insensitively.
//
// An identity match wins. Otherwise a plain name resolves when exactly one
// point carries it. A spelling that matches several points returns an
// *AmbiguousPointError listing their identities; one that matches nothing
// returns (nil, nil).
func ResolveInsertionPoint(ips []InsertionPoint, typeName, name string) (InsertionPoint, error) {
	var byID, byName []InsertionPoint
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if typeName != "" && !strings.EqualFold(ip.Type().String(), typeName) {
			continue
		}
		if pointNameEqual(ip, PointLocator(PointID(ip)), name) {
			byID = append(byID, ip)
		}
		if pointNameEqual(ip, ip.Name(), name) {
			byName = append(byName, ip)
		}
	}
	for _, set := range [][]InsertionPoint{byID, byName} {
		switch len(set) {
		case 0:
			continue
		case 1:
			return set[0], nil
		}
		spec := name
		if typeName != "" {
			spec = typeName + ":" + name
		}
		ids := make([]string, len(set))
		for i, ip := range set {
			ids[i] = PointID(ip)
		}
		return nil, &AmbiguousPointError{Spec: spec, Candidates: ids}
	}
	return nil, nil
}

// FindInsertionPointByID returns the point in ips whose identity is id
// (TYPE:locator[#n]), or nil. It matches identities only: a stored or
// reconstructed identity names one point, never "the only one with that name".
func FindInsertionPointByID(ips []InsertionPoint, id string) InsertionPoint {
	typeName, loc, ok := strings.Cut(id, ":")
	if !ok {
		return nil
	}
	for _, ip := range ips {
		if ip == nil || !strings.EqualFold(ip.Type().String(), typeName) {
			continue
		}
		if pointNameEqual(ip, PointLocator(PointID(ip)), loc) {
			return ip
		}
	}
	return nil
}

func pointNameEqual(ip InsertionPoint, have, want string) bool {
	if ip.Type() == INS_HEADER {
		return strings.EqualFold(have, want)
	}
	return have == want
}

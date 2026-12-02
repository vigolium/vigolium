package httpmsg

// FindInsertionPoint returns the insertion point in ips that typeName and name
// select, or nil when none does or the spelling is ambiguous. typeName is an
// InsertionPointType.String() value (URL_PARAM, BODY_PARAM, HEADER, ...)
// matched case-insensitively, "" for any type. name is the point's identity
// locator (id, id#2, user.address.id — see PointID) or, when exactly one point
// carries it, its plain name. Header names compare case-insensitively, every
// other name exactly.
//
// It is the one "TYPE:name" lookup shared by `fuzz --point`, `ext run
// --insertion` and `finding verify`. Callers that report why a spelling did not
// resolve use ResolveInsertionPoint.
func FindInsertionPoint(ips []InsertionPoint, typeName, name string) InsertionPoint {
	ip, err := ResolveInsertionPoint(ips, typeName, name)
	if err != nil {
		return nil
	}
	return ip
}

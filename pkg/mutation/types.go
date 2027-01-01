package mutation

// ValueType represents the semantic type of a parameter value.
type ValueType int

const (
	TypeUnknown        ValueType = iota
	TypeInteger                  // "123", "0", "-5"
	TypeFloat                    // "3.14", "0.001"
	TypeBoolean                  // "true", "false", "1", "0", "yes", "no"
	TypeUUID                     // "550e8400-e29b-41d4-a716-446655440000"
	TypeEmail                    // "user@example.com"
	TypeTimestamp                // "2026-01-15T10:30:00Z"
	TypeDate                     // "2026-01-15"
	TypeIPv4                     // "192.168.1.10"
	TypeIPv6                     // "::1", "fe80::1"
	TypePath                     // "/api/v1/users"
	TypeEnum                     // Detected from OpenAPI spec or pattern matching
	TypeSequentialID             // "1001" (numeric, in ID-like context)
	TypeStructuredCode           // "ORD-00042", "INV-2024-001"
	TypeJWT                      // "eyJhbGciOi..."
	TypeBase64                   // Valid base64-encoded content
	TypeHexEncoded               // "4a6f686e" (hex-encoded)
	TypeURL                      // "https://example.com/callback"
	TypePhoneNumber              // "+1-555-123-4567"
	TypeCreditCard               // "4532015112830366" (Luhn-valid)
	TypeSlug                     // "my-blog-post", "user_profile_page"
	TypeJSON                     // '{"key":"value"}'
	TypeEmpty                    // ""
)

// String returns the human-readable name of the ValueType.
func (v ValueType) String() string {
	switch v {
	case TypeUnknown:
		return "unknown"
	case TypeInteger:
		return "integer"
	case TypeFloat:
		return "float"
	case TypeBoolean:
		return "boolean"
	case TypeUUID:
		return "uuid"
	case TypeEmail:
		return "email"
	case TypeTimestamp:
		return "timestamp"
	case TypeDate:
		return "date"
	case TypeIPv4:
		return "ipv4"
	case TypeIPv6:
		return "ipv6"
	case TypePath:
		return "path"
	case TypeEnum:
		return "enum"
	case TypeSequentialID:
		return "sequential_id"
	case TypeStructuredCode:
		return "structured_code"
	case TypeJWT:
		return "jwt"
	case TypeBase64:
		return "base64"
	case TypeHexEncoded:
		return "hex_encoded"
	case TypeURL:
		return "url"
	case TypePhoneNumber:
		return "phone_number"
	case TypeCreditCard:
		return "credit_card"
	case TypeSlug:
		return "slug"
	case TypeJSON:
		return "json"
	case TypeEmpty:
		return "empty"
	default:
		return "unknown"
	}
}

// SchemaHint provides optional type information from OpenAPI or other specs.
type SchemaHint struct {
	Type      string   // "integer", "string", "boolean", "number"
	Format    string   // "uuid", "email", "date-time", "uri", etc.
	Enum      []string // Allowed values from spec
	ParamName string   // Parameter name for context-aware detection
}

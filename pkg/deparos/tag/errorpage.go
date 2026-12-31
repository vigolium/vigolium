package tag

import (
	"bytes"
	"regexp"
)

// ErrorPageMatcher detects error messages and stack traces in response body.
type ErrorPageMatcher struct {
	// Patterns for stack traces and error messages
	stackTracePatterns []gatedPattern

	// Pre-lowercased keywords for fast substring checks (no allocations in Match)
	errorKeywords [][]byte
}

// NewErrorPageMatcher creates a new error page matcher.
func NewErrorPageMatcher() *ErrorPageMatcher {
	return &ErrorPageMatcher{
		stackTracePatterns: []gatedPattern{
			// Java/JVM stack traces
			gated(`(?i)at [a-z0-9_.$]+\([^)]+\.java:\d+\)`, anyOf(".java:")),
			gated(`(?i)java\.(lang|io|util|sql)\.[A-Z][a-zA-Z]+Exception`, anyOf("java.lang.", "java.io.", "java.util.", "java.sql."), anyOf("exception")),
			gated(`(?i)org\.springframework\.[a-z.]+Exception`, anyOf("org.springframework."), anyOf("exception")),
			gated(`(?i)javax\.[a-z.]+Exception`, anyOf("javax."), anyOf("exception")),

			// Python stack traces
			gated(`(?i)File "[^"]+\.py", line \d+`, anyOf(".py\", line ")),
			gated(`(?i)Traceback \(most recent call last\)`, anyOf("traceback (most recent call last)")),
			gated(`(?i)(ValueError|TypeError|KeyError|AttributeError|ImportError|RuntimeError|NameError|IndexError|ZeroDivisionError):`, anyOf("error:"),
				anyOf("valueerror:", "typeerror:", "keyerror:", "attributeerror:", "importerror:", "runtimeerror:", "nameerror:", "indexerror:", "zerodivisionerror:")),

			// PHP stack traces
			gated(`(?i)Fatal error:.*on line \d+`, anyOf("fatal error:"), anyOf("on line ")),
			gated(`(?i)Stack trace:[\s\S]{0,100}#\d+ `, anyOf("stack trace:")),
			gated(`(?i)PHP (Warning|Error|Notice|Fatal error|Parse error):`, anyOf("php warning:", "php error:", "php notice:", "php fatal error:", "php parse error:")),
			gated(`(?i)Uncaught (Exception|Error|TypeError) in`, anyOf("uncaught exception in", "uncaught error in", "uncaught typeerror in")),

			// .NET/C# stack traces
			gated(`(?i)at [A-Za-z0-9_.<>]+\([^)]*\) in [^:]+:\s*line \d+`, anyOf(") in "), anyOf("line ")),
			gated(`(?i)System\.(NullReferenceException|ArgumentException|InvalidOperationException|FormatException)`, anyOf("system."), anyOf("system.nullreferenceexception", "system.argumentexception", "system.invalidoperationexception", "system.formatexception")),
			gated(`(?i)Microsoft\.[A-Za-z.]+Exception`, anyOf("microsoft."), anyOf("exception")),

			// Node.js/JavaScript stack traces
			{re: regexp.MustCompile(`(?i)at [A-Za-z0-9_.<>$]+ \([^)]+:\d+:\d+\)`), also: hasLineColumn},
			gated(`(?i)(TypeError|ReferenceError|SyntaxError|RangeError|URIError): `, anyOf("error: "),
				anyOf("typeerror: ", "referenceerror: ", "syntaxerror: ", "rangeerror: ", "urierror: ")),
			gated(`(?i)at (Object|Module|Function)\.<anonymous>`, anyOf("at object.<anonymous>", "at module.<anonymous>", "at function.<anonymous>")),

			// Ruby stack traces
			gated(`(?i)[^:]+\.rb:\d+:in `, anyOf(".rb:")),
			gated(`(?i)(NoMethodError|NameError|ArgumentError|RuntimeError|StandardError): `, anyOf("error: "),
				anyOf("nomethoderror: ", "nameerror: ", "argumenterror: ", "runtimeerror: ", "standarderror: ")),

			// Go stack traces
			gated(`(?i)goroutine \d+ \[`, anyOf("goroutine ")),
			gated(`\t[a-zA-Z0-9_/]+\.go:\d+`, anyOf(".go:")),
			gated(`(?i)panic: `, anyOf("panic: ")),
			gated(`(?i)runtime error:`, anyOf("runtime error:")),

			// SQL errors
			gated(`(?i)SQL syntax.*MySQL`, anyOf("sql syntax"), anyOf("mysql")),
			gated(`(?i)ORA-\d{5}:`, anyOf("ora-")), // Oracle
			gated(`(?i)SQLSTATE\[\w+\]`, anyOf("sqlstate[")),
			gated(`(?i)pg_query\(\): Query failed`, anyOf("pg_query(): query failed")), // PostgreSQL
			gated(`(?i)sqlite3?\.OperationalError`, anyOf(".operationalerror")),        // SQLite
			gated(`(?i)Incorrect syntax near`, anyOf("incorrect syntax near")),         // SQL Server
			gated(`(?i)You have an error in your SQL syntax`, anyOf("you have an error in your sql syntax")),

			// Generic debug/error patterns
			gated(`(?i)<b>(Warning|Fatal error|Parse error)</b>:`, anyOf("<b>"), anyOf("warning</b>:", "error</b>:")),
			gated(`(?i)ASPNETCORE_ENVIRONMENT.*Development`, anyOf("aspnetcore_environment"), anyOf("development")),
			gated(`(?i)Laravel.*Exception`, anyOf("laravel"), anyOf("exception")),
			gated(`(?i)Django.*Error`, anyOf("django"), anyOf("error")),
		},
		// Pre-lowercased keywords for O(1) comparison (no allocation in Match)
		errorKeywords: [][]byte{
			[]byte("exception in thread"),
			[]byte("unhandled exception"),
			[]byte("stack trace"),
			[]byte("internal server error"),
			[]byte("debug mode is on"),
			[]byte("development mode"),
			[]byte("django_settings_module"),
			[]byte("debug = true"),
			[]byte("web-inf/"),
			[]byte("vendor/autoload.php"),
			[]byte("node_modules/"),
			[]byte("__pycache__"),
			[]byte("document_root"),
			[]byte("server_software"),
			[]byte("call stack"),
			[]byte("undefined variable"),
			[]byte("undefined index"),
			[]byte("cannot read property"),
			[]byte("is not defined"),
			[]byte("nullpointerexception"),
			[]byte("stackoverflowerror"),
			[]byte("outofmemoryerror"),
		},
	}
}

// Tag returns the tag this matcher detects.
func (m *ErrorPageMatcher) Tag() Tag {
	return TagErrorPage
}

// Match returns true if error page indicators found in response body.
func (m *ErrorPageMatcher) Match(input *MatchInput) bool {
	// Only check response body (errors are in responses)
	if len(input.ResponseBody) == 0 {
		return false
	}

	body := input.ResponseBody

	// Fast path: check simple keywords first (case-insensitive)
	// Keywords are pre-lowercased in constructor - no allocation per keyword
	lower := input.lowerResponseBody()
	for _, keyword := range m.errorKeywords {
		if bytes.Contains(lower.text, keyword) {
			return true
		}
	}

	// Regex patterns for stack traces
	for i := range m.stackTracePatterns {
		if m.stackTracePatterns[i].match(body, lower) {
			return true
		}
	}

	return false
}

// Ensure ErrorPageMatcher implements TagMatcher
var _ TagMatcher = (*ErrorPageMatcher)(nil)

package notify

import (
	"fmt"
	"strings"
	"time"
)

// SanitizeFilename replaces invalid filename characters with underscores.
func SanitizeFilename(name string) string {
	replacer := strings.NewReplacer(
		"/", "_", "\\", "_", ":", "_", "*", "_",
		"?", "_", "\"", "_", "<", "_", ">", "_", "|", "_",
	)
	return replacer.Replace(name)
}

// GenerateFilename creates a filename for attachments.
// Format: {moduleID}_{host}_{timestamp}.{ext}
func GenerateFilename(moduleID, host, ext string) string {
	return fmt.Sprintf("%s_%s_%d.%s",
		SanitizeFilename(moduleID),
		SanitizeFilename(host),
		time.Now().UnixNano(),
		ext,
	)
}

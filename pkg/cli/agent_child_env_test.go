package cli

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestChildLinkName(t *testing.T) {
	assert.Equal(t, "vigolium.exe", childLinkName("windows"))
	for _, goos := range []string{"linux", "darwin", "freebsd"} {
		assert.Equal(t, "vigolium", childLinkName(goos), goos)
	}
}

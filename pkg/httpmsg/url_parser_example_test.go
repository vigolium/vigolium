package httpmsg_test

import (
	"fmt"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// ExampleGetDefaultPort demonstrates getting default port for protocol
func ExampleGetDefaultPort() {
	fmt.Printf("HTTP default port: %d\n", httpmsg.GetDefaultPort("http"))
	fmt.Printf("HTTPS default port: %d\n", httpmsg.GetDefaultPort("https"))
	fmt.Printf("WS default port: %d\n", httpmsg.GetDefaultPort("ws"))
	fmt.Printf("WSS default port: %d\n", httpmsg.GetDefaultPort("wss"))

	// Output:
	// HTTP default port: 80
	// HTTPS default port: 443
	// WS default port: 80
	// WSS default port: 443
}

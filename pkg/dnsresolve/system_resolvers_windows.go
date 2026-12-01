//go:build windows

package dnsresolve

import (
	"errors"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// systemResolvers returns the DNS servers of every connected network adapter,
// in adapter order. Windows has no /etc/resolv.conf; the adapter list is where
// the system keeps them.
func systemResolvers() ([]string, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_FRIENDLY_NAME
	size := uint32(15 * 1024)
	var buf []byte
	for attempt := 0; ; attempt++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		// ERROR_BUFFER_OVERFLOW reports the size it needs in size; anything
		// else, or a list that keeps growing, is a failure.
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || attempt >= 3 {
			return nil, fmt.Errorf("list network adapters: %w; pass --resolver host[:port]", err)
		}
	}
	var ips []net.IP
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp {
			continue
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip := d.Address.IP(); ip != nil {
				ips = append(ips, ip)
			}
		}
	}
	servers := adapterServers(ips)
	if len(servers) == 0 {
		return nil, errors.New("no DNS server found on a connected network adapter; pass --resolver host[:port]")
	}
	return servers, nil
}

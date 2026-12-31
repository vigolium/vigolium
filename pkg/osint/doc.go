// Package osint asks third parties what they already know about a target:
// certificate logs and passive-DNS sources for its subdomains (Subdomains), and
// internet-wide search engines for its exposed hosts (Search). It backs the
// stateless `vigolium recon` commands. Nothing here contacts the target or
// opens the database.
//
// Most sources come from ProjectDiscovery's subfinder and uncover, used as
// libraries. ToolConfig finds the config files those tools already have on the
// machine, so keys set up for them work here without being copied.
package osint

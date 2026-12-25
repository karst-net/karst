// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"fmt"
	"net/url"
)

// httpsHostURL checks a tenant-supplied API address (an LXD or Nomad
// connection's) and returns it as "https://host[:port]", without a trailing
// slash. The address must be https, name a host, and carry nothing but a
// scheme, host and optional port: no credentials, path, query or fragment
// that could change where the request goes or what it asks for. label
// prefixes the errors ("lxd secret") and example shows a valid address.
func httpsHostURL(label, example, address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%s: address must be an https URL such as %s", label, example)
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", fmt.Errorf("%s: address must be only https://host[:port], with no path, query or credentials", label)
	}
	return "https://" + u.Host, nil
}

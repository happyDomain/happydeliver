// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025-2026 happyDomain
// Authors: Pierre-Olivier Mercier, et al.
//
// This program is offered under a commercial and under the AGPL license.
// For commercial licensing, contact us at <contact@happydomain.org>.
//
// For AGPL licensing:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package msgsign

import (
	"crypto/x509"
	_ "embed"
	"fmt"
	"os"
	"sync"
)

// embeddedEmailRoots holds the authorities Mozilla trusts to issue S/MIME
// certificates, as gathered by roots/update.sh.
//
//go:embed roots/email-roots.pem
var embeddedEmailRoots []byte

// RootsAttribution is the credit for the root certificates carried in the
// binary.
const RootsAttribution = `Certificate authorities trusted for email (S/MIME)
--------------------------------------------------

Source:  Mozilla's root store, https://wiki.mozilla.org/CA/Included_Certificates,
         as published by the Common CA Database, https://www.ccadb.org/,
         fetched by pkg/msgsign/roots/update.sh
License: CDLA-Permissive-2.0, https://www.ccadb.org/rootstores/usage
Changes: none, each certificate is embedded exactly as its authority issued
         it. Only those trusted for email are kept.`

// RootsLicense is the license the CCADB publishes its data under, which asks
// for its text to travel with the data.
//
//go:embed roots/email-roots.LICENSE
var RootsLicense string

// DisableRoots is what LoadRoots understands as "recognise no authority": the
// issuer of a certificate is then left unexamined.
const DisableRoots = "none"

var embeddedRoots = sync.OnceValues(func() (*x509.CertPool, error) {
	return parseRoots(embeddedEmailRoots, "embedded S/MIME root bundle")
})

// LoadRoots returns the authorities to recognise: the embedded ones when path
// is empty, nil when it is DisableRoots, and otherwise those of the PEM file
// it names.
func LoadRoots(path string) (*x509.CertPool, error) {
	switch path {
	case DisableRoots:
		return nil, nil
	case "":
		return embeddedRoots()
	}

	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("unable to read S/MIME root certificates: %w", err)
	}

	return parseRoots(content, path)
}

// parseRoots refuses a file without any certificate: it would otherwise pass
// for a policy trusting nobody.
func parseRoots(content []byte, origin string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(content) {
		return nil, fmt.Errorf("no valid certificate found in %s", origin)
	}

	return pool, nil
}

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

package web

import (
	"encoding/json"
	"errors"
	"html"
	"log"
	"net/netip"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/net/idna"

	"git.happydns.org/happyDeliver/internal/config"
	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/storage"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/pkg/domainname"
)

// pageMeta is what the <head> of a page served from the fallback shell says
// about it. The prerendered pages carry their own, from their <svelte:head>.
type pageMeta struct {
	Title       string
	Description string
	// NoIndex keeps the page out of search engines, while still letting
	// link previews show its title and description.
	NoIndex bool
	// Image is the path of the image a link preview shows, defaultImage
	// when empty. It is served as an absolute URL, which most previews
	// require.
	Image string
}

// defaultImage is the image every page is previewed with, unless its meta
// says otherwise. Both it and the images of the reports are imageWidth by
// imageHeight.
const (
	defaultImage = "/img/og.webp"
	imageWidth   = "1200"
	imageHeight  = "630"
)

// siteName is the name of the site, the same as the og:site_name of app.html.
const siteName = "HappyDeliver"

// metaFunc describes the page a request is for.
type metaFunc func(c *gin.Context) pageMeta

// The descriptions of the check forms, also used for their results. They
// match the ones the forms are prerendered with.
const (
	blacklistDescription = "Test an IP address against multiple DNS-based blacklists (RBLs) to check its reputation."
	bimiDescription      = "Validate the BIMI record a domain publishes, the logo it points at and the Verified Mark Certificate that vouches for it, without sending an email."
	domainDescription    = "Check your domain's email DNS records (MX, SPF, DMARC, BIMI) without sending an email."
)

var defaultMeta = pageMeta{
	Title:       "HappyDeliver - Test Your Email Deliverability",
	Description: "Get detailed insights into your email configuration, authentication, spam score, and more. Open-source, self-hosted, and privacy-focused.",
}

// HTML renders the meta as the tags a search engine or a link preview reads,
// the same ones the PageMeta component writes.
func (m pageMeta) HTML() string {
	title := html.EscapeString(m.Title)
	description := html.EscapeString(m.Description)

	s := "<title>" + title + "</title>" +
		`<meta name="description" content="` + description + `">` +
		`<meta property="og:title" content="` + title + `">` +
		`<meta property="og:description" content="` + description + `">`
	if m.NoIndex {
		s += `<meta name="robots" content="noindex">`
	}
	if m.Image != "" {
		s += imageHTML(m.Image)
	}
	return s
}

// imageHTML renders the tags that give a link preview its image, url being
// absolute.
func imageHTML(url string) string {
	url = html.EscapeString(url)
	return `<meta property="og:image" content="` + url + `">` +
		`<meta property="og:image:width" content="` + imageWidth + `">` +
		`<meta property="og:image:height" content="` + imageHeight + `">` +
		`<meta name="twitter:image" content="` + url + `">`
}

// urlHTML renders the tags that name the URL of a page: og:url, and, for a
// page search engines may index, its canonical URL, so that the links to it
// with a query string or under another path count as one. url must be
// absolute: nothing is rendered otherwise, the host being unknown.
func urlHTML(url string, canonical bool) string {
	if !isAbsoluteURL(url) {
		return ""
	}

	url = html.EscapeString(url)
	s := `<meta property="og:url" content="` + url + `">`
	if canonical {
		s += `<link rel="canonical" href="` + url + `">`
	}
	return s
}

// appJSONLD renders the structured data that presents the instance to search
// engines, on its home page. url and image must be absolute: nothing is
// rendered otherwise, the host being unknown.
func appJSONLD(url, image string) string {
	if !isAbsoluteURL(url) || !isAbsoluteURL(image) {
		return ""
	}

	// json.Marshal escapes <, > and &: no value can close the script.
	data, err := json.Marshal(map[string]any{
		"@context":            "https://schema.org",
		"@type":               "WebApplication",
		"name":                siteName,
		"url":                 url,
		"image":               image,
		"description":         defaultMeta.Description,
		"applicationCategory": "UtilitiesApplication",
		"operatingSystem":     "Any",
		"browserRequirements": "Requires JavaScript",
		"inLanguage":          "en",
		// Nothing in happyDeliver can charge for its use.
		"isAccessibleForFree": true,
		"offers": map[string]string{
			"@type":         "Offer",
			"price":         "0",
			"priceCurrency": "EUR",
		},
	})
	if err != nil {
		log.Println("Unable to generate the structured data of the home page:", err.Error())
		return ""
	}
	return `<script type="application/ld+json">` + string(data) + `</script>`
}

func isAbsoluteURL(url string) bool {
	return strings.HasPrefix(url, "https://") || strings.HasPrefix(url, "http://")
}

// origin is where the pages are reached from, to make absolute the URLs
// link previews and search engines need.
type origin struct {
	// public is the -public-url, scheme://host. Empty, each request tells
	// its own.
	public string
	// trusted are the proxies whose X-Forwarded-Proto and X-Forwarded-Host
	// are believed, when public is empty.
	trusted []netip.Prefix
}

func newOrigin(cfg *config.Config) origin {
	return origin{
		public:  strings.TrimSuffix(cfg.PublicURL, "/"),
		trusted: config.ParsePrefixes(cfg.TrustedProxies),
	}
}

// absoluteURL makes path absolute, on the public URL when one is set.
// Otherwise it uses the scheme and host the request came through:
// X-Forwarded-Proto and X-Forwarded-Host are believed only from one of the
// trusted proxies, as the client IP headers are, and a host that does not
// look like one leaves path as it is.
func (o origin) absoluteURL(c *gin.Context, path string) string {
	if o.public != "" {
		return o.public + path
	}

	scheme := "http"
	if c.Request.TLS != nil {
		scheme = "https"
	}
	host := c.Request.Host

	if fromTrustedProxy(c, o.trusted) {
		if proto, _, _ := strings.Cut(c.GetHeader("X-Forwarded-Proto"), ","); strings.TrimSpace(proto) == "https" || strings.TrimSpace(proto) == "http" {
			scheme = strings.TrimSpace(proto)
		}
		if fwd, _, _ := strings.Cut(c.GetHeader("X-Forwarded-Host"), ","); strings.TrimSpace(fwd) != "" {
			host = strings.TrimSpace(fwd)
		}
	}

	if host == "" || strings.Trim(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]") != "" {
		return path
	}

	return scheme + "://" + host + path
}

func fromTrustedProxy(c *gin.Context, trusted []netip.Prefix) bool {
	peer, err := netip.ParseAddr(c.RemoteIP())
	if err != nil {
		return false
	}
	peer = peer.Unmap()
	for _, prefix := range trusted {
		if prefix.Contains(peer) {
			return true
		}
	}
	return false
}

func fixedMeta(m pageMeta) metaFunc {
	return func(*gin.Context) pageMeta { return m }
}

// noIndexMeta describes the pages that are not worth indexing, the ones that
// are not one of the routes, and the pages that only redirect elsewhere.
var noIndexMeta = fixedMeta(pageMeta{
	Title:       defaultMeta.Title,
	Description: defaultMeta.Description,
	NoIndex:     true,
})

var historyMeta = fixedMeta(pageMeta{
	Title:       "Test History - HappyDeliver",
	Description: defaultMeta.Description,
	NoIndex:     true,
})

// displayIP returns the IP address param holds, written the canonical way,
// or "" if it is not an IP address.
func displayIP(param string) string {
	addr, err := netip.ParseAddr(param)
	// A zone is any string, not part of the address.
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return addr.String()
}

// displayDomain returns the domain name param holds, internationalised names
// written in Unicode, or "" if it is not a domain name.
func displayDomain(param string) string {
	ascii := domainname.ASCII(param)
	if !domainname.IsHostname(ascii) {
		return ""
	}

	if unicode, err := idna.Lookup.ToUnicode(ascii); err == nil {
		return unicode
	}
	return ascii
}

// checkMeta describes the result page of a check: the checked subject
// prefixes the title, unless the route parameter is not a valid one.
func checkMeta(param, title, description string, display func(string) string) metaFunc {
	return func(c *gin.Context) pageMeta {
		m := pageMeta{
			Title:       title + " - HappyDeliver",
			Description: description,
			NoIndex:     true,
		}
		if subject := display(c.Param(param)); subject != "" {
			m.Title = subject + " - " + m.Title
		}
		return m
	}
}

// reportStore is all the pages of a report need from the storage, so tests
// can fake it.
type reportStore interface {
	GetReportSummary(testID uuid.UUID) (*model.TestSummary, error)
	GetReportJSON(testID uuid.UUID) ([]byte, error)
}

// reportMeta describes a test: the report's domain and score when the
// report is there, so a shared link is previewed with them.
func reportMeta(store reportStore) metaFunc {
	return func(c *gin.Context) pageMeta {
		m := pageMeta{
			Title:       "Test - HappyDeliver",
			Description: defaultMeta.Description,
			NoIndex:     true,
		}

		testID, err := utils.Base32ToUUID(c.Param("testid"))
		if err != nil {
			return m
		}
		short := utils.UUIDToBase32(testID)[:7]
		m.Title = "Test " + short + " - HappyDeliver"

		summary, err := store.GetReportSummary(testID)
		if err != nil {
			if !errors.Is(err, storage.ErrNotFound) {
				log.Printf("Unable to read the summary of test %s: %s", testID, err)
			}
			return m
		}

		if summary.FromDomain != nil {
			if domain := displayDomain(*summary.FromDomain); domain != "" {
				m.Title = "Test of " + domain + " " + short + " - HappyDeliver"
			}
		}
		if reportImages() != nil {
			m.Image = reportImagePath(testID)
		}

		if summary.Score == nil {
			m.Description = "Deliverability report: authentication could not be graded."
			return m
		}
		m.Description = "Deliverability score: " + strconv.Itoa(*summary.Score) + "/100"
		if summary.Grade != nil && summary.Grade.Valid() {
			m.Description += " (grade " + string(*summary.Grade) + ")"
		}
		m.Description += "."
		return m
	}
}

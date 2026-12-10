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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/storage"
	"git.happydns.org/happyDeliver/internal/utils"
	"git.happydns.org/happyDeliver/web/ogimage"
)

// reportImages returns the renderer of the images a shared report is
// previewed with, or nil when the web app's build it draws with is not
// embedded: the reports are then previewed with the default image.
var reportImages = sync.OnceValue(func() *ogimage.Renderer {
	if Assets == nil {
		return nil
	}
	build, err := fs.Sub(_assets, "build")
	if err != nil {
		return nil
	}
	r, err := ogimage.New(build)
	if err != nil {
		log.Println("Reports are previewed with the default image:", err)
		return nil
	}
	return r
})

func reportImagePath(testID uuid.UUID) string {
	return "/test/" + utils.UUIDToBase32(testID) + "/og.png"
}

// reportImageCacheSize bounds how many rendered images are kept: a shared
// link is fetched by several previews in a row, each of which would
// otherwise draw it again.
const reportImageCacheSize = 64

type imageCache struct {
	mu    sync.Mutex
	order []string
	png   map[string][]byte
}

func (c *imageCache) get(etag string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	png, ok := c.png[etag]
	return png, ok
}

func (c *imageCache) put(etag string, png []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.png == nil {
		c.png = map[string][]byte{}
	}
	if _, ok := c.png[etag]; ok {
		return
	}
	if len(c.order) >= reportImageCacheSize {
		delete(c.png, c.order[0])
		c.order = c.order[1:]
	}
	c.order = append(c.order, etag)
	c.png[etag] = png
}

// decodeReport tolerates reports stored by older releases, as the result
// page does: a field whose shape has since changed is skipped, and header
// issues are also accepted as the plain list they once were.
func decodeReport(reportJSON []byte) (*model.Report, error) {
	var report model.Report
	var typeErr *json.UnmarshalTypeError
	if err := json.Unmarshal(reportJSON, &report); err != nil && !errors.As(err, &typeErr) {
		return nil, err
	}

	// A legacy list decodes into a non-nil but empty object.
	if h := report.HeaderAnalysis; h != nil && (h.Issues == nil || (h.Issues.Headers == nil && h.Issues.DomainAlignment == nil)) {
		var legacy struct {
			HeaderAnalysis struct {
				Issues []model.Issue `json:"issues"`
			} `json:"header_analysis"`
		}
		if json.Unmarshal(reportJSON, &legacy) == nil && len(legacy.HeaderAnalysis.Issues) > 0 {
			report.HeaderAnalysis.Issues = &model.HeaderIssues{Headers: &legacy.HeaderAnalysis.Issues}
		}
	}

	return &report, nil
}

// serveReportImage draws the image of the report of a test. Its ETag follows
// both the report (a reanalysis changes it) and the background it is drawn
// on (a release may change it).
func serveReportImage(store reportStore) gin.HandlerFunc {
	var cache imageCache

	return func(c *gin.Context) {
		renderer := reportImages()
		if renderer == nil {
			c.Status(http.StatusNotFound)
			return
		}

		testID, err := utils.Base32ToUUID(c.Param("testid"))
		if err != nil {
			c.Status(http.StatusNotFound)
			return
		}

		reportJSON, err := store.GetReportJSON(testID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				c.Status(http.StatusNotFound)
			} else {
				log.Printf("Unable to read the report of test %s: %s", testID, err)
				c.Status(http.StatusInternalServerError)
			}
			return
		}

		sum := sha256.Sum256(append([]byte(renderer.Version()), reportJSON...))
		etag := `"` + hex.EncodeToString(sum[:12]) + `"`

		// Reports are kept out of search engines, their images too.
		c.Header("X-Robots-Tag", "noindex")
		c.Header("Cache-Control", "public, max-age=3600")
		c.Header("ETag", etag)
		if etagMatches(c.GetHeader("If-None-Match"), etag) {
			c.Status(http.StatusNotModified)
			return
		}

		png, ok := cache.get(etag)
		if !ok {
			report, err := decodeReport(reportJSON)
			if err != nil {
				log.Printf("Unable to decode the report of test %s: %s", testID, err)
				c.Status(http.StatusInternalServerError)
				return
			}

			domain := ""
			if report.DnsResults != nil {
				domain = displayDomain(report.DnsResults.FromDomain)
			}

			if png, err = renderer.Render(report, domain); err != nil {
				log.Printf("Unable to draw the image of test %s: %s", testID, err)
				c.Status(http.StatusInternalServerError)
				return
			}
			cache.put(etag, png)
		}

		c.Data(http.StatusOK, "image/png", png)
	}
}

// etagMatches tells whether an If-None-Match header names etag. The header
// may list several tags, or *, and a cache may have weakened them: the
// comparison is weak, as RFC 9110 asks for If-None-Match.
func etagMatches(header, etag string) bool {
	for _, tag := range strings.Split(header, ",") {
		tag = strings.TrimSpace(tag)
		if tag == "*" || strings.TrimPrefix(tag, "W/") == etag {
			return true
		}
	}
	return false
}

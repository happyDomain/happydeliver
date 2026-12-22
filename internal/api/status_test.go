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

package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

func getStatus(t *testing.T, h *APIHandler) (int, model.Status) {
	t.Helper()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	h.GetStatus(c)

	var status model.Status
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatalf("Failed to decode status: %v", err)
	}
	if status.Components == nil {
		t.Fatal("Expected components in the status")
	}
	return w.Code, status
}

// listen returns a listener that never sends anything, as Postfix does while
// all its smtpd are busy.
func listen(t *testing.T, network, addr string) net.Listener {
	t.Helper()

	l, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("Failed to listen: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestGetStatus_Components(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)

	h.components = componentProbe{}
	_, status := getStatus(t, h)
	if want := (model.StatusComponents{Database: utils.PtrTo(model.ComponentStatusUp)}); !reflect.DeepEqual(*status.Components, want) {
		t.Errorf("components = %+v without bundled ones, want only the database", *status.Components)
	}

	mta := listen(t, "tcp", "127.0.0.1:0")
	h.components = componentProbe{addrs: componentAddrs{
		mta: mta.Addr().String(),
	}}
	want := model.StatusComponents{
		Database: utils.PtrTo(model.ComponentStatusUp),
		Mta:      utils.PtrTo(model.ComponentStatusUp),
	}
	check := func(when string) {
		t.Helper()
		if _, status := getStatus(t, h); !reflect.DeepEqual(*status.Components, want) {
			got, _ := json.Marshal(status.Components)
			t.Errorf("%s: components = %s", when, got)
		}
	}
	check("first probe")

	mta.Close()
	check("within the TTL")

	h.components.checkedAt = time.Now().Add(-componentProbeTTL)
	want.Mta = utils.PtrTo(model.ComponentStatusDown)
	check("past the TTL")
}

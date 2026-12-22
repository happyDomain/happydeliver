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

package metrics

import (
	"reflect"
	"strings"

	"git.happydns.org/happyDeliver/internal/model"
)

// authMethod is a field of model.AuthenticationResults holding the result, or
// the results, of an authentication method.
type authMethod struct {
	name  string // as in the report
	field int
}

// authMethods lists the methods from the report itself, for a method added
// there to be counted without a change here.
var authMethods = listAuthMethods()

func listAuthMethods() []authMethod {
	var methods []authMethod

	t := reflect.TypeFor[model.AuthenticationResults]()
	for i := range t.NumField() {
		// *Result, or *[]Result
		elem := t.Field(i).Type.Elem()
		if elem.Kind() == reflect.Slice {
			elem = elem.Elem()
		}

		if elem.Kind() != reflect.Struct {
			continue
		}
		// Leaves the issues out
		if _, ok := elem.FieldByName("Result"); !ok {
			continue
		}

		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		methods = append(methods, authMethod{name: name, field: i})
	}

	return methods
}

// result sums up what the message got for the method in one label value. With
// several results, one per DKIM signature for instance, a single pass is
// enough, as it is for DMARC.
func (a authMethod) result(results model.AuthenticationResults) string {
	value := reflect.ValueOf(results).Field(a.field)
	if value.IsNil() {
		return resultAbsent
	}

	value = value.Elem()
	if value.Kind() != reflect.Slice {
		return resultLabel(value)
	}

	if value.Len() == 0 {
		return resultAbsent
	}
	for i := range value.Len() {
		if label := resultLabel(value.Index(i)); label == resultPass {
			return label
		}
	}
	return resultLabel(value.Index(0))
}

// resultLabel returns the Result of verdict. It may come straight from the
// headers of an uploaded message: a value the report does not define is not
// repeated.
func resultLabel(verdict reflect.Value) string {
	result := verdict.FieldByName("Result")
	if enum, ok := result.Interface().(interface{ Valid() bool }); !ok || !enum.Valid() {
		return valueOther
	}
	return result.String()
}

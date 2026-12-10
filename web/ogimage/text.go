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

package ogimage

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"io/fs"
	"math"

	"github.com/go-text/typesetting/di"
	"github.com/go-text/typesetting/font"
	ot "github.com/go-text/typesetting/font/opentype"
	"github.com/go-text/typesetting/language"
	"github.com/go-text/typesetting/shaping"
	tdfont "github.com/tdewolff/font"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

// loadFont reads the one font of assets matching pattern: the web app's
// variable WOFF2, which the server reuses rather than carrying its own copy.
// It also returns the file's name.
func loadFont(assets fs.FS, pattern string) (*font.Font, string, error) {
	matches, err := fs.Glob(assets, pattern)
	if err != nil {
		return nil, "", err
	}
	if len(matches) != 1 {
		return nil, "", fmt.Errorf("%d fonts match %s, want 1", len(matches), pattern)
	}

	woff2, err := fs.ReadFile(assets, matches[0])
	if err != nil {
		return nil, "", err
	}
	sfnt, err := tdfont.ToSFNT(woff2)
	if err != nil {
		return nil, "", fmt.Errorf("decoding %s: %w", matches[0], err)
	}
	face, err := font.ParseTTF(bytes.NewReader(sfnt))
	if err != nil {
		return nil, "", fmt.Errorf("parsing %s: %w", matches[0], err)
	}
	return face.Font, matches[0], nil
}

var wght = ot.MustNewTag("wght")

// style is how a piece of text is set: the faces carry the weight of a
// variable font, so a style is made per drawing, faces not being safe for
// concurrent use.
type style struct {
	face *font.Face
	size float32
	// tracking is added after each glyph, in pixels (CSS letter-spacing).
	tracking float32
	color    color.Color
}

func newStyle(f *font.Font, weight, size float32, c color.Color) style {
	face := font.NewFace(f)
	face.SetVariations([]font.Variation{{Tag: wght, Value: weight}})
	return style{face: face, size: size, color: c}
}

func (s style) covers(text string) bool {
	for _, r := range text {
		if _, ok := s.face.NominalGlyph(r); !ok {
			return false
		}
	}
	return true
}

func (s style) shape(text string) shaping.Output {
	runes := []rune(text)
	var shaper shaping.HarfbuzzShaper
	return shaper.Shape(shaping.Input{
		Text:      runes,
		RunEnd:    len(runes),
		Direction: di.DirectionLTR,
		Face:      s.face,
		Size:      fixed.Int26_6(s.size * 64),
		Script:    language.Latin,
		Language:  language.NewLanguage("en"),
	})
}

// width is the advance of text set in s, in pixels.
func (s style) width(text string) float32 {
	out := s.shape(text)
	return float32(out.Advance)/64 + s.tracking*float32(len(out.Glyphs))
}

// anchor is where the drawing position sits on the text, as SVG's
// text-anchor.
type anchor int

const (
	start anchor = iota
	middle
)

// draw sets text on img with its baseline at y, starting at x or centred on
// it.
func (s style) draw(img *image.RGBA, text string, x, y float32, a anchor) {
	out := s.shape(text)
	width := float32(out.Advance)/64 + s.tracking*float32(len(out.Glyphs))
	if a == middle {
		x -= width / 2
	}

	// The text is rasterized in its own box, not over the whole image:
	// from above the tallest glyph to below the deepest, with room for
	// overshoots and italics on the sides.
	box := image.Rect(
		int(math.Floor(float64(x-s.size/2))), int(math.Floor(float64(y-s.size*1.2))),
		int(math.Ceil(float64(x+width+s.size/2))), int(math.Ceil(float64(y+s.size*0.5))),
	).Intersect(img.Bounds())
	if box.Empty() {
		return
	}
	ras := vector.NewRasterizer(box.Dx(), box.Dy())
	scale := s.size / float32(s.face.Upem())
	x -= float32(box.Min.X)
	y -= float32(box.Min.Y)

	pen := x
	for _, g := range out.Glyphs {
		gx := pen + float32(g.XOffset)/64
		gy := y - float32(g.YOffset)/64

		if outline, ok := s.face.GlyphData(g.GlyphID).(font.GlyphOutline); ok {
			// Font units go up, image pixels down.
			pt := func(p ot.SegmentPoint) (float32, float32) {
				return gx + p.X*scale, gy - p.Y*scale
			}
			for _, seg := range outline.Segments {
				switch seg.Op {
				case ot.SegmentOpMoveTo:
					// Each contour is closed before the next one starts.
					ras.ClosePath()
					ras.MoveTo(pt(seg.Args[0]))
				case ot.SegmentOpLineTo:
					ras.LineTo(pt(seg.Args[0]))
				case ot.SegmentOpQuadTo:
					x1, y1 := pt(seg.Args[0])
					x2, y2 := pt(seg.Args[1])
					ras.QuadTo(x1, y1, x2, y2)
				case ot.SegmentOpCubeTo:
					x1, y1 := pt(seg.Args[0])
					x2, y2 := pt(seg.Args[1])
					x3, y3 := pt(seg.Args[2])
					ras.CubeTo(x1, y1, x2, y2, x3, y3)
				}
			}
			ras.ClosePath()
		}

		pen += float32(g.Advance)/64 + s.tracking
	}

	ras.Draw(img, box, image.NewUniform(s.color), image.Point{})
}

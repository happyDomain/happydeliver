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

// Package ogimage draws the image a shared report link is previewed with:
// the report's domain, grade and sections over a background baked from
// opengraph-report.svg.
//
// The background and the fonts are those of the web app's build, so the
// image is drawn with the same Lexend and Roboto as the page. Every
// coordinate below comes from opengraph-report.svg (and opengraph.svg, which
// lays out the parts drawn here): move them together.
package ogimage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io/fs"

	"github.com/go-text/typesetting/font"
	"golang.org/x/net/idna"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/sections"
)

// Size of the image, the one Open Graph consumers expect.
const (
	Width  = 1200
	Height = 630
)

const (
	backgroundPath = "img/og-report.png"
	lexendPattern  = "_app/immutable/assets/lexend-latin-wght-normal.*.woff2"
	robotoPattern  = "_app/immutable/assets/roboto-latin-wght-normal.*.woff2"
)

// Renderer draws report images. It is safe for concurrent use.
type Renderer struct {
	version    string
	background *image.RGBA
	lexend     *font.Font
	roboto     *font.Font
}

// New loads the background and fonts from the web app's build.
func New(assets fs.FS) (*Renderer, error) {
	raw, err := fs.ReadFile(assets, backgroundPath)
	if err != nil {
		return nil, err
	}
	bg, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("decoding %s: %w", backgroundPath, err)
	}
	if bg.Bounds() != image.Rect(0, 0, Width, Height) {
		return nil, fmt.Errorf("%s is %v, want %dx%d", backgroundPath, bg.Bounds().Size(), Width, Height)
	}

	r := &Renderer{background: image.NewRGBA(bg.Bounds())}
	draw.Draw(r.background, bg.Bounds(), bg, image.Point{}, draw.Src)

	var lexendFile, robotoFile string
	if r.lexend, lexendFile, err = loadFont(assets, lexendPattern); err != nil {
		return nil, err
	}
	if r.roboto, robotoFile, err = loadFont(assets, robotoPattern); err != nil {
		return nil, err
	}

	// The fonts' names carry the hash of their content.
	sum := sha256.Sum256(append(raw, lexendFile+"\n"+robotoFile+"\n"+drawingVersion...))
	r.version = hex.EncodeToString(sum[:8])
	return r, nil
}

// drawingVersion is to be changed with what Render draws, so that the images
// cached by their version are drawn again.
const drawingVersion = "1"

// Version changes whenever the images drawn for the same report would: a
// new background, other fonts or another drawing.
func (r *Renderer) Version() string {
	return r.version
}

func rgb(hex uint32) color.RGBA {
	return color.RGBA{uint8(hex >> 16), uint8(hex >> 8), uint8(hex), 0xff}
}

// Colours of the light theme, from web/src/app.scss.
var (
	black  = rgb(0x282828) // $hd-black
	gray   = rgb(0x4d4d4d) // $hd-fg-2
	purple = rgb(0x923de9) // $hd-purple-600, the headline accent

	gradeColors = map[byte]color.RGBA{
		'A': rgb(0x00aa7d),
		'B': rgb(0x5cb82e),
		'C': rgb(0xe0a800),
		'D': rgb(0xef7d22),
		'E': rgb(0xe2533f),
		'F': rgb(0xc9302c),
	}
	noGrade = rgb(0x838383) // --hd-grade-none

	// Text colours of the statuses, as the text-* utilities show them.
	toneColors = map[sections.Tone]color.RGBA{
		sections.ToneSuccess: rgb(0x016f4f),
		sections.ToneInfo:    rgb(0x7726c2),
		sections.ToneWarning: rgb(0xbf8306),
		sections.ToneDanger:  rgb(0xc24640),
		sections.ToneMuted:   rgb(0x666666),
	}
)

func gradeColor(grade string) color.RGBA {
	if grade != "" {
		if c, ok := gradeColors[grade[0]]; ok {
			return c
		}
	}
	return noGrade
}

// The card's type keeps the ratios of the result page (display-1 80px, h3
// 24px, fs-2 30px, small 13px), scaled by cardScale.
const cardScale = 1.07

// Left column: where the domain is set and how wide it may grow before it is
// made smaller.
const (
	leftX       = 72
	domainMaxW  = 560
	domainSize  = 60
	domainMinSz = 34
)

const (
	cardCenterX  = 894
	tileOriginX  = 684
	tileOriginY  = 228
	tileStepX    = 216
	tileStepY    = 118
	tileHalfW    = 102
	tilesShown   = 6
	gradeBaseY   = 48
	statusBaseY  = 91
	ellipsis     = "…"
	notAvailable = "N/A"
)

// Render draws the image of a report. domain is the sender's domain as it is
// to be read (Unicode), or empty when the report names none.
func (r *Renderer) Render(report *model.Report, domain string) ([]byte, error) {
	img := image.NewRGBA(r.background.Bounds())
	copy(img.Pix, r.background.Pix)

	r.drawDomain(img, domain)
	var grade string
	if report.Grade != nil {
		grade = string(*report.Grade)
	}
	r.drawGrade(img, grade)
	r.drawTiles(img, report)

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (r *Renderer) drawDomain(img *image.RGBA, domain string) {
	title := newStyle(r.lexend, 700, domainSize, purple)

	if domain == "" {
		title.color = black
		fit(&title, "Deliverability report")
		title.draw(img, "Deliverability report", leftX-2, 270, start)
		return
	}

	newStyle(r.roboto, 400, 25, gray).draw(img, "Deliverability report for", leftX, 200, start)

	// A script the subset of the font lacks is read in its ASCII form.
	if !title.covers(domain) {
		if ascii, err := idna.Lookup.ToASCII(domain); err == nil {
			domain = ascii
		}
	}

	fit(&title, domain)

	// Still too long: the start goes, as the end names the registered
	// domain.
	for runes := []rune(domain); title.width(domain) > domainMaxW && len(runes) > 1; {
		runes = runes[1:]
		domain = ellipsis + string(runes)
	}

	title.draw(img, domain, leftX-2, 270, start)
}

// fit makes the title smaller until text fits the left column, down to
// domainMinSz.
func fit(title *style, text string) {
	for title.size = domainSize; ; title.size -= 2 {
		title.tracking = -0.02 * title.size
		if title.width(text) <= domainMaxW || title.size <= domainMinSz {
			return
		}
	}
}

func (r *Renderer) drawGrade(img *image.RGBA, grade string) {
	shown := grade
	if shown == "" {
		shown = notAvailable
	}
	big := newStyle(r.lexend, 700, 80*cardScale, gradeColor(shown))
	big.tracking = -0.02 * big.size
	big.draw(img, shown, cardCenterX, 134, middle)

	newStyle(r.lexend, 700, 24*cardScale, black).draw(img, sections.GradeLabel(grade), cardCenterX, 178, middle)
}

// The tiles' names are part of the background.
func (r *Renderer) drawTiles(img *image.RGBA, report *model.Report) {
	statuses := sections.Statuses(report)

	for i, section := range sections.Summaries(report) {
		if i >= tilesShown {
			break
		}
		cx := float32(tileOriginX + (i%2)*tileStepX + tileHalfW)
		y := float32(tileOriginY + (i/2)*tileStepY)

		grade := section.Grade
		if section.Unavailable || grade == "" {
			grade = notAvailable
		}
		newStyle(r.roboto, 700, 30*cardScale, gradeColor(grade)).draw(img, grade, cx, y+gradeBaseY, middle)

		status, ok := statuses[section.Key]
		if !ok || section.Unavailable {
			continue
		}
		label := status.Label
		if label == "All checks passed" {
			label = "All passed"
		}
		newStyle(r.roboto, 600, 13*cardScale, toneColors[status.Tone]).draw(img, label, cx, y+statusBaseY, middle)
	}
}

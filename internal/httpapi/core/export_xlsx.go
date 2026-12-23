// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"archive/zip"
	"bufio"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
)

// Excel's limits. A workbook past either is one Excel offers to repair, and
// repairs by discarding.
const (
	// sheetRows is the rows a sheet holds, its header among them.
	sheetRows = 1_048_576
	// cellUnits is the UTF-16 units a cell holds.
	cellUnits = 32_767
)

// asXLSX is a list as an Excel workbook: the rows on the first sheet under
// one header row, and what the file states about itself on the second. The
// facts sit apart because a sheet sorted or filtered in place takes its first
// row as the header.
//
// The facts are written last, so they say what became of the rows above them:
// how many values or rows Excel's limits cut, and whether the file stopped
// early.
//
// Every cell is an inline string, which no spreadsheet evaluates, and carries
// the style that keeps it text when somebody edits it. A leading apostrophe,
// which is what makes a CSV cell inert, would be part of the value here.
var asXLSX = exportFormat{
	contentType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	extension:   "xlsx",
	open: func(ctx huma.Context, out Exporting, now time.Time) sink {
		return workbook(ctx.BodyWriter(), out, preamble(out, now, ctx.URL().RawQuery), sheetRows)
	},
}

// workbook writes a list as a workbook of two sheets, the first holding at
// most the rows given.
func workbook(to io.Writer, out Exporting, stated []Stated, most int) sink {
	book := zip.NewWriter(to)
	for _, part := range workbookParts {
		if w, err := book.Create(part.name); err == nil {
			_, _ = io.WriteString(w, xml.Header+part.body)
		}
	}
	rows := openSheet(book, "xl/worksheets/sheet1.xml", true)
	rows.row(out.Header, headerStyle)
	left := 0
	finish := func(more ...Stated) {
		if left > 0 {
			more = append(more, Stated{"rows left out", fmt.Sprintf(
				"%d, past the %d rows Excel holds", left, most)})
		}
		filter := ""
		if len(out.Header) > 0 {
			filter = `<autoFilter ref="A1:` + columnName(len(out.Header)) + strconv.Itoa(rows.at) + `"/>`
		}
		rows.close(filter)
		about := openSheet(book, "xl/worksheets/sheet2.xml", false)
		for _, one := range stated {
			about.row([]string{one.Label, one.Value}, textStyle)
		}
		// Counted with the facts above written, since one of them can be cut.
		if cut := rows.cut + about.cut; cut > 0 {
			more = append(more, Stated{"values cut", fmt.Sprintf(
				"%d, at the %d characters a cell holds in Excel", cut, cellUnits)})
		}
		for _, one := range more {
			about.row([]string{one.Label, one.Value}, headerStyle)
		}
		about.close("")
		_ = book.Close()
	}
	return sink{
		row: func(row []string) {
			if rows.at >= most {
				left++
				return
			}
			rows.row(row, textStyle)
		},
		flush: func() {
			rows.flush()
			_ = book.Flush()
		},
		cutShort: func() { finish(Stated{"incomplete", "this export stopped early and is incomplete"}) },
		done:     func() { finish() },
	}
}

// The cell styles the workbook declares, by position.
const (
	textStyle   = 1
	headerStyle = 2
)

// workbookParts is every part of the workbook that does not depend on what it
// holds.
var workbookParts = []struct{ name, body string }{
	{"[Content_Types].xml", `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
		`<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>` +
		`<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
		`<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
		`</Types>`},
	{"_rels/.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
		`</Relationships>`},
	{"xl/workbook.xml", `<workbook xmlns="` + sheetSpace + `" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
		`<sheets><sheet name="Export" sheetId="1" r:id="rId1"/><sheet name="About" sheetId="2" r:id="rId2"/></sheets></workbook>`},
	{"xl/_rels/workbook.xml.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>` +
		`<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>` +
		`<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>` +
		`</Relationships>`},
	// The text format, and quotePrefix, by which a value starting with an
	// equals sign stays text once somebody has edited its cell.
	{"xl/styles.xml", `<styleSheet xmlns="` + sheetSpace + `">` +
		`<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>` +
		`<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>` +
		`<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>` +
		`<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>` +
		`<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>` +
		`<xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" quotePrefix="1" applyNumberFormat="1"/>` +
		`<xf numFmtId="49" fontId="1" fillId="0" borderId="0" xfId="0" quotePrefix="1" applyNumberFormat="1" applyFont="1"/></cellXfs>` +
		`<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`},
}

const sheetSpace = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"

// sheet is one worksheet being written.
type sheet struct {
	to *bufio.Writer
	// at is the last row written, and cut the values shortened to fit a cell.
	at, cut int
}

// openSheet begins a worksheet. A part of the archive is written whole before
// the next begins, so one sheet is open at a time.
func openSheet(book *zip.Writer, name string, frozen bool) *sheet {
	part, err := book.Create(name)
	if err != nil {
		// The reader has gone, which every later write finds as well.
		part = io.Discard
	}
	s := &sheet{to: bufio.NewWriter(part)}
	s.write(xml.Header, `<worksheet xmlns="`, sheetSpace, `"><sheetViews><sheetView workbookViewId="0">`)
	if frozen {
		s.write(`<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>`)
	}
	s.write(`</sheetView></sheetViews><sheetFormatPr defaultColWidth="28" defaultRowHeight="15"/><sheetData>`)
	return s
}

func (s *sheet) write(parts ...string) {
	for _, part := range parts {
		_, _ = s.to.WriteString(part)
	}
}

func (s *sheet) flush() { _ = s.to.Flush() }

// row writes one row of text cells. An empty cell is left out, as every
// spreadsheet writes one.
func (s *sheet) row(cells []string, style int) {
	s.at++
	number := strconv.Itoa(s.at)
	s.write(`<row r="`, number, `">`)
	for i, value := range cells {
		text, cut := cellText(value)
		if cut {
			s.cut++
		}
		if text == "" {
			continue
		}
		s.write(`<c r="`, columnName(i+1), number, `" s="`, strconv.Itoa(style),
			`" t="inlineStr"><is><t xml:space="preserve">`)
		_ = xml.EscapeText(s.to, []byte(text))
		s.write(`</t></is></c>`)
	}
	s.write(`</row>`)
}

func (s *sheet) close(after string) {
	s.write(`</sheetData>`, after, `</worksheet>`)
	s.flush()
}

// columnName is a column as a cell reference names it: 1 is A, and 27 is AA.
func columnName(n int) string {
	name := ""
	for ; n > 0; n = (n - 1) / 26 {
		name = string(rune('A'+(n-1)%26)) + name
	}
	return name
}

// escaped is what a reader takes as a character written by its code, such as
// `_x0041_` for "A". A value holding one as text has its first underscore
// written by code, which reads back as the value.
var escaped = regexp.MustCompile(`_(x[0-9A-Fa-f]{4}_)`)

// cellText is a value as a cell holds it, and whether it was cut: the
// characters XML forbids dropped, and no more of it than Excel takes.
func cellText(value string) (string, bool) {
	value = strings.Map(func(r rune) rune {
		switch {
		case r == '\t', r == '\n', r == '\r',
			r >= 0x20 && r <= 0xD7FF, r >= 0xE000 && r <= 0xFFFD, r >= 0x10000 && r <= utf8.MaxRune:
			return r
		}
		return -1
	}, value)
	units := 0
	for at, r := range value {
		units++
		if r > 0xFFFF {
			units++
		}
		if units > cellUnits {
			return written(value[:at]), true
		}
	}
	return written(value), false
}

// written is a value with what a reader takes for an escape escaped. Two
// codes in a row share an underscore, which a pattern matches once, so it is
// asked again until none is left.
func written(value string) string {
	if !strings.Contains(value, "_x") {
		return value
	}
	var b strings.Builder
	for {
		at := escaped.FindStringIndex(value)
		if at == nil {
			b.WriteString(value)
			return b.String()
		}
		b.WriteString(value[:at[0]])
		b.WriteString("_x005F_")
		// The closing underscore is left to open the next.
		b.WriteString(value[at[0]+1 : at[1]-1])
		value = value[at[1]-1:]
	}
}

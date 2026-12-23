// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// aCell is one cell as a workbook holds it.
type aCell struct {
	At      string `xml:"r,attr"`
	Type    string `xml:"t,attr"`
	Style   string `xml:"s,attr"`
	Formula string `xml:"f"`
	Text    string `xml:"is>t"`
}

// readBook is a workbook's parts, and the cells of its two sheets by row.
func readBook(t *testing.T, book []byte) (map[string]string, [2][][]aCell) {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(book), int64(len(book)))
	if err != nil {
		t.Fatalf("the file is no archive: %v", err)
	}
	parts := map[string]string{}
	for _, file := range archive.File {
		r, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("%s: %v", file.Name, err)
		}
		if _, twice := parts[file.Name]; twice {
			t.Errorf("the archive holds %s twice", file.Name)
		}
		parts[file.Name] = string(body)
		// Well formed throughout, which a strict reader requires.
		for d := xml.NewDecoder(bytes.NewReader(body)); ; {
			if _, err := d.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("%s does not parse: %v", file.Name, err)
			}
		}
	}
	var sheets [2][][]aCell
	for i, name := range []string{"xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml"} {
		var read struct {
			Rows []struct {
				Cells []aCell `xml:"c"`
			} `xml:"sheetData>row"`
		}
		if err := xml.Unmarshal([]byte(parts[name]), &read); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, row := range read.Rows {
			sheets[i] = append(sheets[i], row.Cells)
		}
	}
	return parts, sheets
}

// texts is a row's cells as text.
func texts(row []aCell) []string {
	out := make([]string, 0, len(row))
	for _, cell := range row {
		out = append(out, cell.Text)
	}
	return out
}

// hostileCells is text chosen to be misread by a spreadsheet, and what the
// file holds for each.
var hostileCells = []struct{ what, given, held string }{
	{"a formula", `=HYPERLINK("http://x","y")`, `=HYPERLINK("http://x","y")`},
	{"a formula by another sign", "+1+1", "+1+1"},
	{"an at sign", "@SUM(A1)", "@SUM(A1)"},
	{"a number", "007", "007"},
	{"markup", "</t></is></c><c>&<!--]]>", "</t></is></c><c>&<!--]]>"},
	{"outer spaces", "  two  ", "  two  "},
	{"characters XML forbids", "a\x00b\x0b\x1f\uFFFEc", "abc"},
	{"bytes that are no text", "a\xff\xfeb", "a\uFFFD\uFFFDb"},
	{"an escape as text", "_x0041_", "_x005F_x0041_"},
	{"two escapes sharing an underscore", "_x0041_x0042_", "_x005F_x0041_x005F_x0042_"},
	{"nearly an escape", "_x41_ _xyz", "_x41_ _xyz"},
	{"beyond the basic plane", "\U0001F600", "\U0001F600"},
	{"line breaks", "a\r\nb\tc", "a\r\nb\tc"},
}

func TestAWorkbookHoldsEveryValueAsText(t *testing.T) {
	var file bytes.Buffer
	out := workbook(&file, Exporting{Header: []string{"what", "value"}},
		[]Stated{{"export", "things"}, {"narrowed by", "=1+1"}}, sheetRows)
	for _, one := range hostileCells {
		out.row([]string{one.what, one.given})
	}
	out.row([]string{"empty", ""})
	out.flush()
	out.done()

	parts, sheets := readBook(t, file.Bytes())
	rows := sheets[0]
	if len(rows) != len(hostileCells)+2 {
		t.Fatalf("the sheet holds %d rows, want the header and %d", len(rows), len(hostileCells)+1)
	}
	if got := texts(rows[0]); !slices.Equal(got, []string{"what", "value"}) {
		t.Errorf("the header reads %q", got)
	}
	for i, one := range hostileCells {
		cell := rows[i+1][1]
		if cell.Text != one.held {
			t.Errorf("%s: %q is held as %q, want %q", one.what, one.given, cell.Text, one.held)
		}
		if cell.Type != "inlineStr" || cell.Formula != "" || cell.Style != "1" {
			t.Errorf("%s is a cell of type %q, style %q, formula %q; want text", one.what, cell.Type, cell.Style, cell.Formula)
		}
	}
	if last := rows[len(rows)-1]; len(last) != 1 {
		t.Errorf("an empty value is written as a cell: %+v", last)
	}
	// The header's and every other cell's.
	if got := strings.Count(parts["xl/styles.xml"], `quotePrefix="1"`); got != 2 {
		t.Errorf("%d styles keep a value text once its cell is edited, want both", got)
	}
	if !strings.Contains(parts["xl/worksheets/sheet1.xml"], `<autoFilter ref="A1:B15"/>`) {
		t.Error("the filter does not cover the rows written")
	}
	if got := texts(sheets[1][1]); !slices.Equal(got, []string{"narrowed by", "=1+1"}) {
		t.Errorf("the second sheet states %q", got)
	}
	if len(sheets[1]) != 2 {
		t.Errorf("the second sheet states %d facts, want 2, since nothing was cut", len(sheets[1]))
	}
}

func TestAWorkbookSaysWhatExcelsLimitsCut(t *testing.T) {
	var file bytes.Buffer
	out := workbook(&file, Exporting{Header: []string{"value"}}, []Stated{{"export", "things"}}, 3)
	// One unit past the limit, the last character two units wide.
	out.row([]string{strings.Repeat("a", cellUnits-1) + "\U0001F600"})
	out.row([]string{strings.Repeat("b", cellUnits)})
	out.row([]string{"past the last row"})
	out.row([]string{"and another"})
	out.done()

	_, sheets := readBook(t, file.Bytes())
	if len(sheets[0]) != 3 {
		t.Fatalf("the sheet holds %d rows, want 3", len(sheets[0]))
	}
	if got := sheets[0][1][0].Text; got != strings.Repeat("a", cellUnits-1) {
		t.Errorf("the long value is held at %d units, want it cut before the character that does not fit", len(utf16.Encode([]rune(got))))
	}
	if got := sheets[0][2][0].Text; len(got) != cellUnits {
		t.Errorf("a value exactly at the limit is held at %d characters", len(got))
	}
	said := map[string]string{}
	for _, row := range sheets[1] {
		said[row[0].Text] = row[1].Text
	}
	if !strings.HasPrefix(said["rows left out"], "2,") || !strings.HasPrefix(said["values cut"], "1,") {
		t.Errorf("the file says %q, want 2 rows left out and 1 value cut", said)
	}
}

func TestAWorkbookCutShortOpensAndSaysSo(t *testing.T) {
	var file bytes.Buffer
	out := workbook(&file, Exporting{Header: []string{"value"}}, []Stated{{"export", "things"}}, sheetRows)
	out.row([]string{"one"})
	out.cutShort()
	_, sheets := readBook(t, file.Bytes())
	if len(sheets[0]) != 2 || sheets[1][len(sheets[1])-1][0].Text != "incomplete" {
		t.Errorf("the file holds %d rows and says %+v", len(sheets[0]), sheets[1])
	}
}

func TestAColumnIsNamedAsASpreadsheetNamesIt(t *testing.T) {
	for n, want := range map[int]string{1: "A", 26: "Z", 27: "AA", 52: "AZ", 53: "BA", 702: "ZZ", 703: "AAA"} {
		if got := columnName(n); got != want {
			t.Errorf("column %d is named %q, want %q", n, got, want)
		}
	}
}

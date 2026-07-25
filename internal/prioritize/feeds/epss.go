// SPDX-License-Identifier: Apache-2.0

package feeds

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// epssScoreDateLayouts covers the timestamp formats seen in the EPSS comment
// header (`#model_version:v2023.03.01,score_date:2026-07-24T00:00:00+0000`).
var epssScoreDateLayouts = []string{
	"2006-01-02T15:04:05-0700",
	time.RFC3339,
	"2006-01-02",
}

// ParseEPSS reads the FIRST EPSS score file, gzip-compressed or plain.
//
// The published file starts with a `#` comment carrying the model version and
// score date, followed by a `cve,epss,percentile` header. Rows that are
// malformed or carry unparsable numbers are skipped and counted so one bad
// line cannot cost the whole feed.
func ParseEPSS(reader io.Reader) (map[string]EPSSScore, parsedFeed, error) {
	decompressed, err := maybeGunzip(reader)
	if err != nil {
		return nil, parsedFeed{}, err
	}

	buffered := bufio.NewReader(decompressed)
	parsed, err := readEPSSComments(buffered)
	if err != nil {
		return nil, parsedFeed{}, err
	}

	scores := make(map[string]EPSSScore)
	records := csv.NewReader(buffered)
	records.FieldsPerRecord = -1
	records.ReuseRecord = true

	first := true
	for {
		record, err := records.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, parsedFeed{}, fmt.Errorf("read EPSS scores: %w", err)
		}

		if first {
			first = false
			// The column header is not a data row, so it is neither stored
			// nor counted as malformed.
			if isEPSSHeader(record) {
				continue
			}
		}

		if !appendEPSSRecord(scores, record) {
			parsed.Skipped++
		}
	}
	parsed.Entries = len(scores)

	return scores, parsed, nil
}

func isEPSSHeader(record []string) bool {
	return len(record) > 0 && strings.EqualFold(strings.TrimSpace(record[0]), "cve")
}

// appendEPSSRecord stores one row and reports whether it was usable.
func appendEPSSRecord(scores map[string]EPSSScore, record []string) bool {
	if len(record) < 3 {
		return false
	}

	cve := NormalizeCVE(record[0])
	if !strings.HasPrefix(cve, "CVE-") {
		return false
	}

	score, err := strconv.ParseFloat(strings.TrimSpace(record[1]), 64)
	if err != nil {
		return false
	}
	percentile, err := strconv.ParseFloat(strings.TrimSpace(record[2]), 64)
	if err != nil {
		return false
	}

	scores[cve] = EPSSScore{CVE: cve, Score: score, Percentile: percentile}

	return true
}

// readEPSSComments consumes the leading `#` lines and extracts the feed
// version and score date from them.
func readEPSSComments(buffered *bufio.Reader) (parsedFeed, error) {
	var parsed parsedFeed
	for {
		next, err := buffered.Peek(1)
		if errors.Is(err, io.EOF) {
			return parsed, nil
		}
		if err != nil {
			return parsed, fmt.Errorf("read EPSS header: %w", err)
		}
		if next[0] != '#' {
			return parsed, nil
		}

		line, err := buffered.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return parsed, fmt.Errorf("read EPSS header: %w", err)
		}

		applyEPSSComment(&parsed, line)
		if errors.Is(err, io.EOF) {
			return parsed, nil
		}
	}
}

func applyEPSSComment(parsed *parsedFeed, line string) {
	for _, field := range strings.Split(strings.TrimPrefix(strings.TrimSpace(line), "#"), ",") {
		key, value, found := strings.Cut(field, ":")
		if !found {
			continue
		}

		switch strings.TrimSpace(key) {
		case "model_version":
			parsed.Version = strings.TrimSpace(value)
		case "score_date":
			parsed.Published = parseEPSSTime(value)
		}
	}
}

func parseEPSSTime(value string) time.Time {
	trimmed := strings.TrimSpace(value)
	for _, layout := range epssScoreDateLayouts {
		if parsed, err := time.Parse(layout, trimmed); err == nil {
			return parsed.UTC()
		}
	}

	return time.Time{}
}

// maybeGunzip transparently decompresses gzip input so operator-supplied
// files work whether or not they were unpacked.
func maybeGunzip(reader io.Reader) (io.Reader, error) {
	buffered := bufio.NewReader(reader)
	magic, err := buffered.Peek(2)
	if err != nil {
		// Too short to be gzip; let the CSV reader report an empty feed.
		return buffered, nil
	}
	if magic[0] != 0x1f || magic[1] != 0x8b {
		return buffered, nil
	}

	decompressed, err := gzip.NewReader(buffered)
	if err != nil {
		return nil, fmt.Errorf("decompress EPSS scores: %w", err)
	}

	return decompressed, nil
}

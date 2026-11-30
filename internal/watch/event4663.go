package watch

import (
	"encoding/xml"
	"strconv"
	"strings"
	"time"
)

// rec4663 is one parsed Windows Security event 4663 ("an attempt was made to
// access an object").
type rec4663 struct {
	RecordID uint64
	Time     time.Time
	Path     string
	PID      int
	Mask     uint32 // AccessMask; bit 0x1 = ReadData/ListDirectory
}

type xmlEvents struct {
	Events []struct {
		System struct {
			RecordID    uint64 `xml:"EventRecordID"`
			EventID     int    `xml:"EventID"`
			TimeCreated struct {
				SystemTime string `xml:"SystemTime,attr"`
			} `xml:"TimeCreated"`
		} `xml:"System"`
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"EventData>Data"`
	} `xml:"Event"`
}

// parseEvent4663 parses `wevtutil qe ... /f:xml` output: zero or more <Event>
// elements with no common root. Events that are not 4663 are skipped.
func parseEvent4663(raw string) ([]rec4663, error) {
	var doc xmlEvents
	if err := xml.Unmarshal([]byte("<Events>"+raw+"</Events>"), &doc); err != nil {
		return nil, err
	}
	var out []rec4663
	for _, e := range doc.Events {
		if e.System.EventID != 4663 {
			continue
		}
		r := rec4663{RecordID: e.System.RecordID}
		r.Time, _ = time.Parse(time.RFC3339Nano, e.System.TimeCreated.SystemTime)
		for _, d := range e.Data {
			v := strings.TrimSpace(d.Value)
			switch d.Name {
			case "ObjectName":
				r.Path = v
			case "ProcessId":
				n, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(v), "0x"), parseBase(v), 64)
				if err == nil {
					r.PID = int(n)
				}
			case "AccessMask":
				n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(v), "0x"), parseBase(v), 32)
				if err == nil {
					r.Mask = uint32(n)
				}
			}
		}
		if r.Path != "" {
			out = append(out, r)
		}
	}
	return out, nil
}

// parseBase: Windows prints these as 0x-prefixed hex; accept plain decimal too.
func parseBase(v string) int {
	if strings.HasPrefix(strings.ToLower(v), "0x") {
		return 16
	}
	return 10
}

// parseAnyRecordID returns the highest EventRecordID in raw wevtutil XML of
// any event type (used to place the bookmark at "now").
func parseAnyRecordID(raw string) (uint64, error) {
	var doc xmlEvents
	if err := xml.Unmarshal([]byte("<Events>"+raw+"</Events>"), &doc); err != nil {
		return 0, err
	}
	var max uint64
	for _, e := range doc.Events {
		if e.System.RecordID > max {
			max = e.System.RecordID
		}
	}
	return max, nil
}

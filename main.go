package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	SpamhausIPv4Drop = "https://www.spamhaus.org/drop/drop_v4.json"
	SpamhausIPv6Drop = "https://www.spamhaus.org/drop/drop_v6.json"
	CINSBadGuys      = "https://cinsscore.com/list/ci-badguys.txt"
	VetterIPv4       = "https://vetter.sh/lists/vetter-all-7d.v4.txt"
	VetterIPv6       = "https://vetter.sh/lists/vetter-all-7d.v6.txt"
)

type BlocklistType string

const (
	SpamHause BlocklistType = "Spamhaus DROP List"
	CINSArmy  BlocklistType = "CINS Army List"
	Vetter    BlocklistType = "Vetter IP Blocklist"
)

// BlockList is the blocklist
type BlockList struct {
	Metadata Metadata
	Records  io.Reader
}

func (b BlockList) WriteFile(folder string) error {
	r := bufio.NewReader(b.Records)

	f, err := os.OpenFile(filepath.Join(folder, b.Metadata.Filename), os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		return err
	}
	defer f.Close()

	if _, err := r.WriteTo(f); err != nil {
		return err
	}

	return nil
}

// Metadata represents the list provider metadata
type Metadata struct {
	Type      BlocklistType
	Timestamp time.Time `json:"timestamp"`
	Copyright string    `json:"copyright"`
	URL       string
	Filename  string
}

// GenerateHeader generates the metadata header
func (md Metadata) GenerateHeader() []string {
	return []string{
		fmt.Sprintf("; %s %s - %s", md.Type, md.Timestamp.Format(time.DateOnly), md.Copyright),
		fmt.Sprintf("; %s", md.URL),
		fmt.Sprintf("; Last-Modified: %s", md.Timestamp.Format(time.RFC1123)),
		fmt.Sprintf("; Expires: %s", md.Timestamp.Add(93600*time.Second).Format(time.RFC1123)),
	}
}

// UnmarshalJSON implements the Unmarshaler interface
func (md *Metadata) UnmarshalJSON(b []byte) error {
	type MD Metadata

	tmp := struct {
		Timestamp int64 `json:"timestamp"`
		*MD
	}{
		MD: (*MD)(md),
	}

	if err := json.Unmarshal(b, &tmp); err != nil {
		return err
	}

	md.Timestamp = time.Unix(tmp.Timestamp, 0).UTC()

	return nil
}

// SpamhausRecord is a POGO type for deserializing data from spamhaus
type SpamhausRecord struct {
	CIDR  string `json:"cidr"`
	SBLID string `json:"sblid"`
	RIR   string `json:"apnic"`
}

// GetSpamhaus gets list data from Spamhaus
func GetSpamhaus(url string) (*BlockList, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("expected 200 from %s; received %d", url, resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	lines, metadata := lines[:len(lines)-1], lines[len(lines)-1]

	var md Metadata
	if err := json.Unmarshal([]byte(metadata), &md); err != nil {
		return nil, err
	}
	md.URL = url
	md.Type = SpamHause

	ipType := ""
	if strings.Contains(url, "v4") {
		ipType = "ipv4"
	} else if strings.Contains(url, "v6") {
		ipType = "ipv6"
	}

	md.Filename = fmt.Sprintf("spamhaus_%s.txt", ipType)

	ret := md.GenerateHeader()

	for _, r := range lines {
		var record SpamhausRecord
		if err := json.Unmarshal([]byte(r), &record); err != nil {
			return nil, err
		}
		ret = append(ret, fmt.Sprintf("%s ; %s", record.CIDR, record.SBLID))
	}

	return &BlockList{
		Metadata: md,
		Records:  strings.NewReader(strings.Join(ret, "\n")),
	}, nil
}

// GetCINS gets list data from CINS Army
func GetCINS(url string) (*BlockList, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("expected 200 from %s; received %d", url, resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	md := Metadata{
		Timestamp: time.Now().UTC(),
		Copyright: "",
		URL:       url,
		Filename:  "cins_army.txt",
		Type:      CINSArmy,
	}
	ret := md.GenerateHeader()

	return &BlockList{
		Metadata: md,
		Records:  strings.NewReader(strings.Join(ret, "\n") + "\n" + string(body)),
	}, nil
}

// GetVetter gets list data from Vetter
func GetVetter(url string) (*BlockList, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("expected 200 from %s; received %d", url, resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	ipType := ""
	if strings.Contains(url, "v4") {
		ipType = "ipv4"
	} else if strings.Contains(url, "v6") {
		ipType = "ipv6"
	}

	md := Metadata{
		Timestamp: time.Now().UTC(),
		Copyright: "",
		URL:       url,
		Filename:  fmt.Sprintf("vetter_%s.txt", ipType),
		Type:      Vetter,
	}
	ret := md.GenerateHeader()

	return &BlockList{
		Metadata: md,
		Records:  strings.NewReader(strings.Join(ret, "\n") + "\n" + string(body)),
	}, nil
}

func main() {
	slog.Info("Getting Spamhaus IPv4 DROP list")
	SpamhauseIPv4, err := GetSpamhaus(SpamhausIPv4Drop)
	if err != nil {
		slog.Error("Failed getting Spamhaus IPv4 DROP list", "error", err)
	}
	slog.Info("Retrieved Spamhaus IPv4 DROP list")

	slog.Info("Getting Spamhaus IPv6 DROP list")
	SpamhauseIPv6, err := GetSpamhaus(SpamhausIPv6Drop)
	if err != nil {
		slog.Error("Failed getting Spamhaus IPv6 DROP list", "error", err)
	}
	slog.Info("Retrieved Spamhaus IPv6 DROP list")

	slog.Info("Getting CINS Army list")
	CINS, err := GetCINS(CINSBadGuys)
	if err != nil {
		slog.Error("Failed getting CINS Army list", "error", err)
	}
	slog.Info("Retrieved CINS Army list")

	slog.Info("Getting Vetter IPv4 list")
	VetterV4, err := GetVetter(VetterIPv4)
	if err != nil {
		slog.Error("Failed getting Vetter IPv4 list", "error", err)
	}
	slog.Info("Retrieved Vetter IPv4 list")

	slog.Info("Getting Vetter IPv6 list")
	VetterV6, err := GetVetter(VetterIPv6)
	if err != nil {
		slog.Error("Failed getting Vetter IPv6 list", "error", err)
	}
	log.Println("Retrieved Vetter IPv6 list")

	wd, err := os.Getwd()
	if err != nil {
		slog.Error("Error getting working directory", "error", err)
		os.Exit(1)
	}

	ListsDir := filepath.Join(wd, "lists")
	for _, bl := range []*BlockList{
		SpamhauseIPv4,
		SpamhauseIPv6,
		CINS,
		VetterV4,
		VetterV6,
	} {
		slog.Info("Writing list", "filename", bl.Metadata.Filename, "type", bl.Metadata.Type)
		if err := bl.WriteFile(ListsDir); err != nil {
			slog.Error("Error writing list", "error", err, "filename", bl.Metadata.Filename, "type", bl.Metadata.Type)
			panic(err)
		}
	}
}

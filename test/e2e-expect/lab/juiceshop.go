package lab

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// JuiceShopImage pins a Juice Shop release. `latest` follows the project's
// development snapshots, and juiceShopProgress holds this release's challenge
// ids: after changing the tag, SettleJuiceShop says which are missing.
const JuiceShopImage = "bkimminich/juice-shop:v20.4.0"

// juiceShopChecks are the challenges Juice Shop checks with database queries
// on every request it routes, for as long as they are unsolved.
var juiceShopChecks = []string{
	"changeProductChallenge", "csafChallenge", "dlpPastebinDataLeakChallenge", "feedbackChallenge",
	"hiddenImageChallenge", "knownVulnerableComponentChallenge", "leakedApiKeyChallenge",
	"supplyChainAttackChallenge", "systemPromptExtractionChallenge", "typosquattingAngularChallenge",
	"typosquattingNpmChallenge", "vulnerableDockerImageChallenge", "weirdCryptoChallenge",
}

// juiceShopProgress is the "continue code" that restores juiceShopChecks as
// solved: hashids over their ids (30,37,43,44,65,78,80,88,89,108,110,114,116)
// with the salt and alphabet of Juice Shop's routes/continueCode.
const juiceShopProgress = "4Px5YqgzM1aGQQuNsJHRNum5spjCJKUnDtKWIl1FoOf9RtRgGl6mjOkVKZWB"

// SettleJuiceShop makes a fresh Juice Shop able to stand a scan. Out of the
// box it starts some twenty SQLite queries per request, unawaited, to see
// whether juiceShopChecks were just solved. At scan rates SQLite falls behind,
// the backlog grows ~430 KB a request, and Node runs out of heap whatever its
// size. Solved challenges are not checked; the vulnerabilities stay.
func SettleJuiceShop(base string) error {
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	req, err := http.NewRequest(http.MethodPut, base+"/rest/continue-code/apply/"+juiceShopProgress, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("restore Juice Shop progress: %s", resp.Status)
	}

	// The restore answers before its writes land.
	var open []string
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if open, err = unsolvedJuiceShopChecks(client, base); err == nil && len(open) == 0 {
			return nil
		}
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("challenges still unsolved after restoring Juice Shop progress: %s", strings.Join(open, ", "))
}

func unsolvedJuiceShopChecks(client *http.Client, base string) ([]string, error) {
	resp, err := client.Get(base + "/api/Challenges")
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var doc struct {
		Data []struct {
			Key    string `json:"key"`
			Solved bool   `json:"solved"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("read Juice Shop challenges: %w", err)
	}
	solved := map[string]bool{}
	for _, c := range doc.Data {
		solved[c.Key] = c.Solved
	}
	var open []string
	for _, key := range juiceShopChecks {
		if !solved[key] {
			open = append(open, key)
		}
	}
	return open, nil
}

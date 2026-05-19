// Package notification sends alerts to Slack, Teams, email, and SIEM.
package notification

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Channel identifies a notification destination.
type Channel string

const (
	ChannelSlack  Channel = "slack"
	ChannelTeams  Channel = "teams"
	ChannelSIEM   Channel = "siem"
	ChannelStdout Channel = "stdout"
)

// Event is the notification payload.
type Event struct {
	Timestamp  time.Time
	Title      string
	SecretName string
	AssetID    string
	Env        string
	Actor      string
	Success    bool
	Message    string
}

// Notifier dispatches events to configured channels.
type Notifier struct {
	channel    Channel
	webhookURL string
}

// New creates a Notifier for the given channel and optional webhook URL.
func New(channel Channel, webhookURL string) *Notifier {
	return &Notifier{channel: channel, webhookURL: webhookURL}
}

// Send dispatches the event.
func (n *Notifier) Send(evt Event) {
	evt.Timestamp = time.Now()
	switch n.channel {
	case ChannelSlack:
		n.sendSlack(evt)
	case ChannelTeams:
		n.sendTeams(evt)
	case ChannelSIEM:
		n.sendSIEM(evt)
	default:
		icon := "[OK]"
		if !evt.Success {
			icon = "[FAIL]"
		}
		fmt.Printf("NOTIFY %s %s | secret=%s asset=%s env=%s | %s\n",
			icon, evt.Title, evt.SecretName, evt.AssetID, evt.Env, evt.Message)
	}
}

func (n *Notifier) sendSlack(evt Event) {
	if n.webhookURL == "" {
		fmt.Printf("[SLACK-STUB] %s: %s (secret=%s)\n", evt.Title, evt.Message, evt.SecretName)
		return
	}
	icon := ":white_check_mark:"
	if !evt.Success {
		icon = ":x:"
	}
	payload := map[string]interface{}{
		"text": fmt.Sprintf("%s *%s*\n>Secret: `%s` | Asset: `%s` | Env: `%s`\n>%s",
			icon, evt.Title, evt.SecretName, evt.AssetID, evt.Env, evt.Message),
	}
	n.post(payload)
}

func (n *Notifier) sendTeams(evt Event) {
	if n.webhookURL == "" {
		fmt.Printf("[TEAMS-STUB] %s: %s (secret=%s)\n", evt.Title, evt.Message, evt.SecretName)
		return
	}
	payload := map[string]interface{}{
		"@type":    "MessageCard",
		"@context": "http://schema.org/extensions",
		"summary":  evt.Title,
		"text": fmt.Sprintf("**%s** | secret: %s | env: %s | actor: %s\n%s",
			evt.Title, evt.SecretName, evt.Env, evt.Actor, evt.Message),
	}
	n.post(payload)
}

func (n *Notifier) sendSIEM(evt Event) {
	if n.webhookURL == "" {
		fmt.Printf("[SIEM-STUB] CEF event: %s secret=%s\n", evt.Title, evt.SecretName)
		return
	}
	b, _ := json.Marshal(evt)
	n.postRaw(b)
}

func (n *Notifier) post(payload interface{}) {
	b, _ := json.Marshal(payload)
	n.postRaw(b)
}

func (n *Notifier) postRaw(b []byte) {
	resp, err := http.Post(n.webhookURL, "application/json", bytes.NewReader(b))
	if err != nil {
		fmt.Printf("[NOTIFY-ERR] %v\n", err)
		return
	}
	_ = resp.Body.Close()
}

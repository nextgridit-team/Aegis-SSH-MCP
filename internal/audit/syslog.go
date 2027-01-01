package audit

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// RFC 5424 constants for the syslog copy of the audit stream.  The copy is
// sent with facility 13 (log audit) and an informational, notice or warning
// severity that follows the record's decision.
const (
	syslogFacilityAudit = 13
	syslogVersion       = 1
	syslogAppName       = "aegis-ssh-mcp"
	syslogMsgID         = "audit"
	syslogTimestampForm = "2006-01-02T15:04:05.000000Z"
	syslogMaxHostLength = 255
)

// syslogSeverity maps an audit decision to the RFC 5424 severity code.
func syslogSeverity(decision string) int {
	switch decision {
	case "ERROR":
		return 4
	case "FAIL", "CANCELLED":
		return 5
	default:
		return 6
	}
}

// syslogPriority combines the log audit facility with the decision severity.
func syslogPriority(decision string) int {
	return syslogFacilityAudit*8 + syslogSeverity(decision)
}

// syslogHostname returns the local host name as an RFC 5424 HOSTNAME field
// value.  Characters outside printable US-ASCII become '-', and an empty or
// unavailable host name becomes the NILVALUE "-".
func syslogHostname() string {
	name, err := os.Hostname()
	if err != nil {
		return "-"
	}
	cleaned := strings.Map(func(r rune) rune {
		if r > 0x20 && r <= 0x7e {
			return r
		}
		return '-'
	}, name)
	if len(cleaned) > syslogMaxHostLength {
		cleaned = cleaned[:syslogMaxHostLength]
	}
	if cleaned == "" {
		return "-"
	}
	return cleaned
}

// syslogMessage builds one RFC 5424 SYSLOG-MSG with the JSON audit record as
// the message body and NILVALUE structured data.
func syslogMessage(fields syslogFields, at time.Time, decision string, record []byte) []byte {
	header := "<" + strconv.Itoa(syslogPriority(decision)) + ">" +
		strconv.Itoa(syslogVersion) + " " +
		at.UTC().Format(syslogTimestampForm) + " " +
		fields.hostname + " " +
		syslogAppName + " " +
		fields.procID + " " +
		syslogMsgID + " - "

	body := sanitizeSyslogBody(record)
	message := make([]byte, 0, len(header)+len(body))
	message = append(message, header...)
	message = append(message, body...)
	return message
}

// syslogFields holds the per-process header values of the syslog copy.
type syslogFields struct {
	hostname string
	procID   string
}

// newSyslogFields captures the process identity once at startup.
func newSyslogFields() syslogFields {
	return syslogFields{
		hostname: syslogHostname(),
		procID:   strconv.Itoa(os.Getpid()),
	}
}

// sanitizeSyslogBody replaces every control character in a message body with
// a space.  The JSON encoder already escapes control characters, so this is a
// second guard that keeps a line break or other control byte out of the
// framed syslog message.
func sanitizeSyslogBody(body []byte) []byte {
	clean := make([]byte, len(body))
	for i, b := range body {
		if b < 0x20 || b == 0x7f {
			clean[i] = ' '
			continue
		}
		clean[i] = b
	}
	return clean
}

// octetCountFrame wraps a SYSLOG-MSG in the RFC 6587 octet-counting frame used
// by RFC 5425 syslog over TLS: the message byte length, one space, the
// message.  The frame carries no line-break delimiter that record text could
// alter.
func octetCountFrame(message []byte) []byte {
	prefix := strconv.Itoa(len(message)) + " "
	frame := make([]byte, 0, len(prefix)+len(message))
	frame = append(frame, prefix...)
	frame = append(frame, message...)
	return frame
}

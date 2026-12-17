package scanner

import "time"

type Confidence int

const (
	ConfLow    Confidence = iota + 1
	ConfMedium
	ConfHigh
	ConfCertain
)

func (c Confidence) String() string {
	switch c {
	case ConfLow:
		return "Low"
	case ConfMedium:
		return "Medium"
	case ConfHigh:
		return "High"
	case ConfCertain:
		return "Certain"
	default:
		return "Unknown"
	}
}

type Config struct {
	TargetURL   string
	Timeout     time.Duration
	Threads     int
	UserAgent   string
	Proxy       string
	Insecure    bool
	Modules     []string
	Verbose     bool
	Quiet       bool
	OutputFmt   string
	OutputFile  string
	RateLimit   time.Duration
	MaxRequests int
}

type Finding struct {
	Category   string     `json:"category"`
	Name       string     `json:"name"`
	Value      string     `json:"value,omitempty"`
	Confidence Confidence `json:"confidence"`
	Details    string     `json:"details,omitempty"`
	Evidence   []string   `json:"evidence,omitempty"`
}

type ModuleResult struct {
	Module   string    `json:"module"`
	Findings []Finding `json:"findings"`
	Error    string    `json:"error,omitempty"`
	Duration float64   `json:"duration_seconds"`
}

type ScanResult struct {
	Target       string            `json:"target"`
	IP           string            `json:"ip,omitempty"`
	StartTime    time.Time         `json:"start_time"`
	EndTime      time.Time         `json:"end_time"`
	Duration     float64           `json:"duration_seconds"`
	Modules      []ModuleResult    `json:"modules"`
	Summary      map[string]string `json:"summary"`
	RequestCount int               `json:"total_requests"`
}

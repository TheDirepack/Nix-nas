package main

type readinessDescriptor struct {
	TimeoutSeconds       int              `json:"timeoutSeconds"`
	IntervalMilliseconds int              `json:"intervalMilliseconds"`
	Probes               []readinessProbe `json:"probes"`
}

type readinessProbe struct {
	Type            string  `json:"type"`
	Unit            string  `json:"unit"`
	Host            *string `json:"host"`
	Port            int     `json:"port"`
	URL             string  `json:"url"`
	Path            string  `json:"path"`
	AcceptStatusMin *int    `json:"acceptStatusMin"`
	AcceptStatusMax *int    `json:"acceptStatusMax"`
}

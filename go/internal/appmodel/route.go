package appmodel

type Route struct {
	Service, Route, AuthMode, RequiredCapability string
	OnDemandWake                                 bool
	Networks                                     []string
	Exposure                                     Exposure
	Target                                       struct {
		Type, Host, Socket string
		Port               int
	}
	Proxy struct {
		StripPrefix, AddPrefix                          string
		RequestHeaders, ResponseHeaders, RequireHeaders map[string]string
		RemoveRequestHeaders, TrustedIdentityHeaders    []string
	}
}

type Exposure struct {
	Type, Path       string
	Paths, Hostnames []string
}

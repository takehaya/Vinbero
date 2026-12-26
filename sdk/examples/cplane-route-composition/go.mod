module github.com/takehaya/vinbero/sdk/examples/cplane-route-composition

go 1.25.5

require github.com/takehaya/vinbero v0.0.0

require github.com/osrg/gobgp/v4 v4.11.0 // indirect

replace github.com/takehaya/vinbero => ../../..

// Dependency-module replacements are not inherited by this guest module.
replace github.com/osrg/gobgp/v4 => github.com/takehaya/gobgp/v4 v4.11.0-mup-draft01.2.0.20261226211836-1abf8215dd36

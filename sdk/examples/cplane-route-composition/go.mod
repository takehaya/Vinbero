module github.com/takehaya/vinbero/sdk/examples/cplane-route-composition

go 1.26.0

require github.com/takehaya/vinbero v0.0.0

require github.com/osrg/gobgp/v4 v4.12.0 // indirect

replace github.com/takehaya/vinbero => ../../..

// Dependency-module replacements are not inherited by this guest module.
replace github.com/osrg/gobgp/v4 => github.com/takehaya/gobgp/v4 v4.0.0-20261230112133-8907b6c0f8af

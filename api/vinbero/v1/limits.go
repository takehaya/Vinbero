package vinberov1

import "time"

// MinTickInterval is the shortest nonzero interval vinberod uses for a
// control-plane plugin's on_tick callback.
const MinTickInterval = 100 * time.Millisecond

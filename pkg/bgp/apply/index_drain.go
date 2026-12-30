package apply

// trimDrainedIndex runs after a removal, under the index's own lock.
// Deleting the last key leaves the map's storage allocated. Remember
// whether the index was large during the drain so a small set of routes
// flapping between present and absent can keep reusing its map. Each
// index drains independently, including when a failed write delays one.
func trimDrainedIndex[K comparable, V any](index *map[K]V, large *bool) {
	const keep = 1024
	switch {
	case len(*index) >= keep:
		*large = true
	case len(*index) == 0 && *large:
		*index = make(map[K]V)
		*large = false
	}
}

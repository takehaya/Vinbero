package plugin

import "reflect"

// AuxSizeForTest returns the size NewPluginAux checks against
// SidAuxPluginRawMax for T.
func AuxSizeForTest[T any]() int {
	size, _ := decodeLayout(reflect.TypeOf((*T)(nil)).Elem())
	return size
}

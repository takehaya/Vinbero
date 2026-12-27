# Reading declaration status

Go control-plane plugins use `observe.View` to track outstanding declarations.
Call `Update` with each batch and wait until `Replaying` is false before using `Items`.
The custom behavior controller uses `Decode` to log waiting routes.
Keep this package while the SDK supports the `self` topic or any controller imports it.

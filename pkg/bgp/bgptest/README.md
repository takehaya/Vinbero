# BGP test listeners

The live BGP tests use this package to bind a listener before giving its port to a peer.
The helpers can be removed when those tests can pass an open listener to GoBGP or ask it for an ephemeral port.

# Privacy

The inventory scanner and the report writer run on the machine where you start them. They read the tree you point them at and write a report on that machine. They do not open network connections. They do not send source code, scan results, or telemetry to BTQ Technologies Corp. or to anyone else.

The TLS check is separate. When you run it, it asks OpenSSL to connect to the host and port you name. That connection is a TLS handshake with that host. It does not attach the repository, the inventory, or telemetry.

Tests in this repository fail if the inventory scanner or the report writer import a network library or open a socket.

"""Runtime environments for dynamic testing (M5).

Target code runs only inside SAFE-owned, disposable Linux containers (isolation ``container_i2``)
whose boundary is verified before use:

* the target sits on an internal network with no route out;
* a SAFE-configured gateway publishes it on loopback only;
* the target runs unprivileged, with every capability dropped, a read-only root and limits;
* there are no host mounts and no Docker socket.

The deprecated macOS scanner sandbox (ADR-0020) is never used for target execution. Native macOS
execution and exploit validation need a disposable macOS VM (I3), which is not available on this
host; those capabilities are disabled and report their blocker. See ADR-0024.
"""

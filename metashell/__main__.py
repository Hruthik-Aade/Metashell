#!/usr/bin/env python3
"""Entry point for `python -m metashell`."""

from metashell.app import MetaShell


def main() -> None:
    app = MetaShell()
    try:
        app.run()
    except KeyboardInterrupt:
        pass
    finally:
        if app.msf:
            app.msf.shutdown()


if __name__ == "__main__":
    main()

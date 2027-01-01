"""PackageSentinel standalone launcher: local backend + health check."""
import os, sys, threading, time, urllib.request, webbrowser
def main():
    args = sys.argv[1:]
    if args and args[0] in ("--help", "-h", "help"):
        print("PackageSentinel - version-aware npm/PyPI security analysis (research prototype)")
        print("Usage: PackageSentinel [--cli <args...>]   (default: start local backend on 127.0.0.1:8765)")
        return 0
    if args and args[0] == "--cli":
        sys.argv = [sys.argv[0]] + args[1:]
        from packagesentinel.cli import app
        app(); return 0
    port = int(os.environ.get("PACKAGESENTINEL_PORT", "8765"))
    import uvicorn
    from packagesentinel.api import app as api_app
    def health():
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
                    if r.status == 200:
                        print(f"PackageSentinel backend healthy: http://127.0.0.1:{port}/health")
                        print("API docs: http://127.0.0.1:%d/docs  (Ctrl+C to stop)" % port)
                        if os.environ.get("PACKAGESENTINEL_OPEN_BROWSER") == "1":
                            webbrowser.open(f"http://127.0.0.1:{port}/docs")
                        return
            except Exception:
                time.sleep(0.2)
        print("Backend did not become healthy; check logs above.", file=sys.stderr)
    threading.Thread(target=health, daemon=True).start()
    uvicorn.run(api_app, host="127.0.0.1", port=port, log_level="info")
    return 0
if __name__ == "__main__":
    raise SystemExit(main())

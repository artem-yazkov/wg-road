#!/usr/bin/env python3
import asyncio, signal, sys

active = 0
maximum = 0
accepted = 0

async def handle(reader, writer):
    global active, maximum, accepted
    accepted += 1
    active += 1
    if active > maximum:
        maximum = active
    try:
        while True:
            data = await reader.read(4096)
            if not data:
                break
    except Exception:
        pass
    finally:
        active -= 1
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

async def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18081
    server = await asyncio.start_server(handle, "0.0.0.0", port, backlog=65535)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    print(f"load target listening on {port}", flush=True)
    async with server:
        await stop.wait()
    print(f"target stats: accepted={accepted} max_active={maximum} active={active}", flush=True)

if __name__ == "__main__":
    asyncio.run(main())

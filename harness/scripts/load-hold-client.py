#!/usr/bin/env python3
import asyncio, os, sys

async def main():
    host = sys.argv[1]
    port = int(sys.argv[2])
    count = int(sys.argv[3])
    ready_file = sys.argv[4]
    stop_file = sys.argv[5]
    done_file = sys.argv[6]
    writers = []

    async def connect_one():
        last_err = None
        for attempt in range(5):
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=60.0
                )
                # Keep reader referenced via task? writer holds transport; reader remains valid.
                _ = reader
                writers.append(writer)
                return True
            except Exception as e:
                last_err = e
                await asyncio.sleep(0.2)
        print(f"connect failed: {last_err}", file=sys.stderr, flush=True)
        return False

    batch = 2000
    failed = 0
    for start in range(0, count, batch):
        end = min(count, start + batch)
        results = await asyncio.gather(*[connect_one() for _ in range(end - start)])
        failed += sum(1 for r in results if not r)
        if (start // batch) % 10 == 0:
            print(f"opened {len(writers)}/{count}", flush=True)
    if failed:
        print(f"failed to open {failed} connections", file=sys.stderr, flush=True)
        for w in writers:
            w.close()
        sys.exit(1)
    with open(ready_file, "w") as f:
        f.write(str(len(writers)))
    print(f"all {len(writers)} connections open, waiting for stop file", flush=True)
    while not os.path.exists(stop_file):
        await asyncio.sleep(0.1)
    for w in writers:
        w.close()
    try:
        await asyncio.gather(*[w.wait_closed() for w in writers])
    except Exception:
        pass
    await asyncio.sleep(0.5)
    with open(done_file, "w") as f:
        f.write("done")
    print(f"closed {len(writers)} connections", flush=True)

if __name__ == "__main__":
    asyncio.run(main())

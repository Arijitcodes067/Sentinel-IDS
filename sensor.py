"""Passive one-second IP traffic summaries and local WebSocket dashboard."""
import argparse
import asyncio
import json
from collections import Counter, defaultdict, deque
from pathlib import Path

from aiohttp import web
from scapy.all import IP, IPv6, TCP, UDP, ICMP, PcapReader, AsyncSniffer
from sklearn.ensemble import IsolationForest

DOCS = Path(__file__).parent / 'docs'
ORIGIN = 'http://127.0.0.1:8765'


class Detector:
    def __init__(self):
        self.baseline = []
        self.model = None
        self.reset()

    def reset(self):
        self.protocols = Counter()
        self.size = 0
        self.syn = defaultdict(Counter)
        self.echo = Counter()
        self.dns = Counter()
        self.sources = Counter()

    def add(self, packet):
        ip = packet.getlayer(IP) or packet.getlayer(IPv6)
        if ip is None:
            return
        src, dst = ip.src, ip.dst
        layer = ip.payload
        self.size += len(packet)
        self.sources[src] += 1
        protocol = 'Other'
        if isinstance(layer, TCP):
            protocol = 'TCP'
            if layer.flags.S and not layer.flags.A:
                self.syn[src, dst][layer.dport] += 1
        elif isinstance(layer, UDP):
            protocol = 'UDP'
            if layer.dport == 53:
                self.dns[src, dst] += 1
        elif isinstance(layer, ICMP):
            protocol = 'ICMP'
            if layer.type == 8:
                self.echo[src, dst] += 1
        self.protocols[protocol] += 1

    def finish(self):
        alerts = []

        def flag(level, title, pair, detail):
            alerts.append([level, title, *pair, detail])

        for pair, ports in self.syn.items():
            if len(ports) >= 12:
                flag('High', 'Port scan suspected', pair, f'SYN packets to {len(ports)} distinct TCP ports')
            for port, count in ports.items():
                if port in (22, 3389) and count >= 8:
                    flag('Medium', 'Repeated access attempts', pair, f'{count} SYN packets to TCP port {port}')
                elif count >= 50:
                    flag('High', 'SYN burst', pair, f'{count} SYN packets to TCP port {port}')
        for pair, count in self.echo.items():
            if count >= 30:
                flag('High', 'ICMP flood suspected', pair, f'{count} echo requests')
        for pair, count in self.dns.items():
            if count >= 25:
                flag('Medium', 'DNS traffic spike', pair, f'{count} UDP packets to port 53')

        n = sum(self.protocols.values())
        features = [n, self.size, len(self.sources), self.protocols['UDP']]
        if self.model is None:
            if n and not alerts:
                self.baseline.append(features)
                if len(self.baseline) == 30:
                    self.model = IsolationForest(n_estimators=64, random_state=42,
                                                 contamination=0.03).fit(self.baseline)
        elif n and not alerts and self.model.predict([features])[0] == -1:
            flag('Low', 'Traffic anomaly', ('Network', 'All hosts'),
                 f'Isolation Forest outlier across {len(self.sources)} sources, {n} packets')

        frame = dict(protocols=dict(self.protocols), size=self.size, alerts=alerts,
                     baseline=len(self.baseline))
        self.reset()
        return frame


def replay(path):
    detector = Detector()
    second = None
    with PcapReader(str(path)) as packets:
        for packet in packets:
            stamp = int(packet.time)
            if second is None:
                second = stamp
            while second < stamp:
                yield detector.finish()
                second += 1
            detector.add(packet)
        if second is not None:
            yield detector.finish()


def application(args):
    history = deque(maxlen=300)
    clients = set()
    mode = 'Live capture' if args.interface else 'PCAP replay'
    status = 'Running'

    async def stream(request):
        if request.headers.get('Origin') != ORIGIN:
            raise web.HTTPForbidden()
        ws = web.WebSocketResponse(heartbeat=20)
        await ws.prepare(request)
        clients.add(ws)
        try:
            await ws.send_json(dict(mode=mode, history=list(history), status=status))
            async for _ in ws:
                pass
        finally:
            clients.discard(ws)
        return ws

    async def broadcast(message):
        for ws in tuple(clients):
            try:
                await asyncio.wait_for(ws.send_json(message), 1)
            except (ConnectionError, asyncio.TimeoutError):
                clients.discard(ws)

    async def collect():
        nonlocal status
        sniffer = None
        try:
            if args.interface:
                detector = Detector()
                loop = asyncio.get_running_loop()
                sniffer = AsyncSniffer(iface=args.interface, store=False, promisc=False,
                                       prn=lambda p: loop.call_soon_threadsafe(detector.add, p))
                sniffer.start()
            else:
                frames = replay(args.pcap)
            while True:
                await asyncio.sleep(1)
                if sniffer:
                    if not sniffer.running:
                        sniffer.join()
                        raise RuntimeError('Capture stopped')
                    frame = detector.finish()
                else:
                    frame = await asyncio.to_thread(next, frames, None)
                    if frame is None:
                        status = 'Replay complete'
                        break
                history.append(frame)
                await broadcast(dict(frame=frame))
        except Exception as exc:
            print('Sensor error:', exc)
            status = 'Sensor error · check terminal'
        finally:
            if sniffer and sniffer.running:
                sniffer.stop()
        await broadcast(dict(status=status))

    async def lifecycle(app):
        task = asyncio.create_task(collect())
        yield
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    async def page(request):
        if request.host != '127.0.0.1:8765':
            raise web.HTTPForbidden()
        return web.FileResponse(DOCS / 'index.html')

    app = web.Application()
    app.cleanup_ctx.append(lifecycle)
    app.router.add_get('/', page)
    app.router.add_get('/ws', stream)
    app.router.add_get('/{file:app.js|style.css}', lambda r: web.FileResponse(DOCS / r.match_info['file']))
    return app


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--interface')
    source.add_argument('--pcap', type=Path)
    web.run_app(application(parser.parse_args()), host='127.0.0.1', port=8765)

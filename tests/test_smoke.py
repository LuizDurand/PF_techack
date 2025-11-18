import asyncio
from src.phishing_detector import analyze_url

async def _run():
    r = await analyze_url('https://example.com')
    assert isinstance(r.score, int)

def test_smoke():
    asyncio.run(_run())

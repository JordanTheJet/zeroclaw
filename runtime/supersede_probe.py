import cancel_probe as probe
import tempfile
from pathlib import Path
import asyncio

async def supersede(binary, root, env, _, sessions, old, new):
    research, support, editor = sessions
    await research.start('research')
    await support.start('support')
    await editor.rpc('initialize',protocol_version=1)
    await research.prompt('stream until all writes complete')
    await old.streaming.wait()
    before=(await research.status())['published_revision']
    for i,target in enumerate(['openai.new','openai.old','openai.new'],1):
        await probe.cli(binary, root, env, target)
        status=await research.status()
        assert status['published_revision']['sequence']==before['sequence']+i, status
        records=probe.outcomes(status,research)
        assert len(records)==1 and records[0][1]=='pending' and records[0][2]==before['sequence']+i, records
        print("Saved", target, "session status", records[0][1], "revision", records[0][2])
    prior=(root/'config.toml').read_bytes()
    try:
        await editor.rpc('config/set',prop='agents.research.model_provider',value='openai.unknown')
    except RuntimeError as error:
        cause = error.args[0]
        assert isinstance(cause, dict) and 'openai.unknown' in cause['message'], cause
        print("Unknown model refused", cause['code'])
    else:
        raise AssertionError('invalid selection committed')
    assert (root/'config.toml').read_bytes()==prior
    refused=await research.status()
    assert refused['published_revision']==status['published_revision']
    assert probe.outcomes(refused,research)==records
    old.release.set()
    await research.completed('old')
    installed=probe.outcomes(await research.status(),research)
    assert len(installed)==1 and installed[0][1]=='applied_live' and installed[0][2]==before['sequence']+3, installed
    print("Installed", installed[0][1], "revision", installed[0][2])
    await research.prompt('follow-up')
    await research.completed('new')
    assert old.requests==['old'] and new.requests==['new']
    return 'PASS 3 edits supersede pending binding, bad reference refused, revision 3 installed once'

async def main():
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="zc-retry-") as directory:
        binary = Path('target/debug/zeroclaw').resolve(strict=True)
        original = probe.digest(binary)
        print('Binary SHA256', original, flush=True)
        print(await probe.run(binary, supersede, Path(directory)))
        assert probe.digest(binary) == original

if __name__ == '__main__':
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    asyncio.run(main())

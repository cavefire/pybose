"""Control a speaker that accepts an empty token, without a Bose account.

Jailbroken speakers can be configured to accept an empty token, which allows you to control them without a Bose account. This example shows how to connect to such a speaker and send commands.

Speakers that need a token from the Bose cloud reject the requests with 401.
"""

import sys

sys.path.insert(0, "../")

import asyncio
import json

from pybose import BoseAuth, BoseSpeaker


async def main(host: str) -> None:
    auth = BoseAuth(use_empty_token=True)

    bose = BoseSpeaker(bose_auth=auth, host=host)
    bose.attach_receiver(
        lambda data: print(
            f"Received unsolicited message: {json.dumps(data, indent=4)}"
        )
    )
    await bose.connect()
    print(f"Connected to device {bose.get_device_id()}")
    response = await bose.get_system_info()
    print(response)
    response = await bose.get_audio_volume()
    print(response)
    response = await bose.get_now_playing()
    print(response)
    await bose.disconnect()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: python {sys.argv[0]} <host>")
        sys.exit(1)
    asyncio.run(main(sys.argv[1]))

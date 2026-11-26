"""Generate narration for each scene with Sarvam AI Bulbul TTS."""
import base64, os, sys, winreg
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scenes import SCENES
from sarvamai import SarvamAI

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
os.makedirs(OUT, exist_ok=True)

key = os.environ.get("SARVAM_API_KEY")
if not key:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
        key = winreg.QueryValueEx(k, "SARVAM_API_KEY")[0]

SPEAKER = os.environ.get("TTS_SPEAKER", "priya")
client = SarvamAI(api_subscription_key=key)
only = {int(x) for x in sys.argv[1:]}
for i, s in enumerate(SCENES):
    if only and i not in only:
        continue
    r = client.text_to_speech.convert(
        text=s["say"].strip(), language_code="en-IN", model="bulbul:v3", speaker=SPEAKER,
        pace=1.0, speech_sample_rate=24000,
    )
    data = b"".join(base64.b64decode(a) for a in r.audios)
    with open(os.path.join(OUT, f"voice_{i:02d}.wav"), "wb") as f:
        f.write(data)
    print("voice", i, len(data), "bytes")

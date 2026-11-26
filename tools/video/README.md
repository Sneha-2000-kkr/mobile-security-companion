# Explainer video generator

Builds `docs/aegis_explainer.mp4`: 13 slides + narration voiced by [Sarvam AI](https://www.sarvam.ai/) Bulbul TTS.

```bash
pip install sarvamai imageio-ffmpeg playwright
export SARVAM_API_KEY=...            # never commit it
python tts.py                        # -> out/voice_XX.wav   (python tts.py 3 5 to redo scenes 3 and 5)
python render_slides.py              # -> out/slide_XX.png   (uses installed Chrome/Edge)
python build_video.py                # -> ../../docs/aegis_explainer.mp4
```

Edit narration and slide content in `scenes.py`. Change voice with `TTS_SPEAKER=shubh`.

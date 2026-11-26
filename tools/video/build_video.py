"""Combine slide PNGs + Sarvam voice WAVs into one MP4."""
import os, subprocess, wave, glob
import imageio_ffmpeg

FF = imageio_ffmpeg.get_ffmpeg_exe()
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
FINAL = os.path.abspath(os.path.join(OUT, "..", "..", "..", "docs", "aegis_explainer.mp4"))
os.chdir(OUT)
slides = sorted(glob.glob("slide_*.png"))
lines = []
for png in slides:
    i = png[6:8]
    with wave.open(f"voice_{i}.wav") as w:
        d = w.getnframes() / w.getframerate()
    T, FO = round(d + 1.2, 2), round(d + 0.8, 2)
    seg = f"seg_{i}.mp4"
    subprocess.run([FF, "-y", "-loglevel", "error", "-loop", "1", "-framerate", "30", "-i", png, "-i", f"voice_{i}.wav",
        "-filter_complex", f"[0:v]fade=t=in:st=0:d=0.4,fade=t=out:st={FO}:d=0.4,format=yuv420p[v];"
                           f"[1:a]adelay=400|400,apad,aresample=48000[a]",
        "-map", "[v]", "-map", "[a]", "-t", str(T), "-c:v", "libx264", "-preset", "medium", "-crf", "20",
        "-tune", "stillimage", "-r", "30", "-c:a", "aac", "-b:a", "160k", "-ac", "2", seg], check=True)
    lines.append(f"file '{seg}'")
    print("segment", i, f"{T}s")
open("list.txt", "w").write("\n".join(lines) + "\n")
subprocess.run([FF, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", "list.txt", "-c", "copy",
                "-movflags", "+faststart", FINAL], check=True)
print("done", FINAL, os.path.getsize(FINAL))

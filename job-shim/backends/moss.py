#!/usr/bin/env python3
"""text-to-sfx on a MOSS-SoundEffect v2 service (`POST /generate`).

    prompt     the sound; required
    params     duration_ms (1-30 s, default 10 s), steps (1-100, default 50),
               seed
    options    cfg_scale (0-20), sigma_shift (0-20)
    outputs    sfx.wav (48 kHz mono 16-bit)

The service answers with the WAV's bytes and nothing else, so there is no file
for a reply to name. It shares its GPU with another service and unloads when
that one needs it, so a job can wait for the GPU and then for a reload.
"""

from __future__ import annotations

import _common as c


def main() -> None:
    args = c.arguments(__doc__ or "")
    service = c.Service(args.service)
    params = c.params(args.params, ("duration_ms", "steps", "seed"))
    options = c.options(args.options, {"cfg_scale": (0, 20), "sigma_shift": (0, 20)})
    prompt = args.prompt.strip()
    if not prompt:
        raise c.Invalid("text-to-sfx needs a prompt")
    if len(prompt.encode()) > c.MAX_PROMPT_BYTES:
        raise c.Invalid(f"the prompt is longer than {c.MAX_PROMPT_BYTES} bytes")

    duration_ms = c.within("duration_ms", params.get("duration_ms"), 1_000, 30_000, 10_000) or 10_000
    body: dict[str, object] = {
        "prompt": prompt,
        # Whole seconds go as an integer; the service takes a number.
        "duration_s": duration_ms // 1000 if duration_ms % 1000 == 0 else duration_ms / 1000,
        "steps": c.within("steps", params.get("steps"), 1, 100, 50),
        "seed": c.a_seed(params.get("seed")),
    }
    for name in ("cfg_scale", "sigma_shift"):
        if name in options:
            body[name] = options[name]

    c.progress(args.out, 0)
    # The service holds one request at a time, and the first after the GPU
    # changed hands loads the weights again.
    status, data = service.request("POST", "/generate", c.json_body(body), timeout=1800)
    if status != 200:
        raise c.for_status(status, data, "POST /generate")
    c.check_magic(data, "wav")
    c.write_output(args.out, "sfx.wav", data)


if __name__ == "__main__":
    c.run(main)

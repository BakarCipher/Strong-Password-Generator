# BakarCipher - Strong Password Generator

BakarCipher is a responsive web app that generates random passwords in the browser using the Web Crypto API. It lets you customize the character pool and preview password strength as you change settings.

## Features

- Choose a length from 4 to 64 characters and enable uppercase letters, lowercase letters, digits, or symbols.
- Exclude look-alike characters or prevent repeats. If the unique-character pool is too small, the app caps the length at the pool size.
- Generate, regenerate, visually mask, or copy the current password.
- View a strength rating, estimated entropy and crack times, pool size, and character distribution.
- Keep up to 10 recent entries in a clearable, in-memory history. Entries are visually blurred by default and can be copied from the list.
- Switch between light and dark themes and browse password hygiene and multi-factor authentication tips.

## Tech stack and architecture

The app uses HTML, CSS, and vanilla JavaScript. It has no package dependencies or build step.

| File | Responsibility |
| --- | --- |
| [index.html](index.html) | Generator controls, diagnostics dashboard, history, and security tips |
| [style.css](style.css) | Responsive layout, theme styles, and optional Google Fonts with local fallbacks |
| [script.js](script.js) | Web Crypto generation, diagnostics, UI events, clipboard actions, and in-memory history |

Generation uses `window.crypto.getRandomValues()` with rejection sampling for random indexes and a Fisher–Yates shuffle. The app does not transmit generated passwords. The current password and history live in page memory and are cleared on reload. The theme preference is saved in `localStorage`.

## Run locally

Open `index.html` directly in a modern browser. To test clipboard behavior, use a localhost server. If Python 3 is already available, run this command from the project root:

```sh
python -m http.server 8000 --bind 127.0.0.1
```

Open `http://localhost:8000/`. Clipboard access depends on the browser's secure-context and permission rules. There are no environment variables, API keys, migrations, or database setup steps.

## Accounts, roles, and demo access

The app has no backend, authentication, or user roles. For a demo, open the app and generate disposable sample output. Keep real credentials out of screenshots, recordings, and shared clipboard history.

## Testing

The project ships without an automated test suite. To smoke-test it in a browser:

1. Generate at both length limits and confirm the result uses the enabled character classes. Disable every class and check for the validation message.
2. Enable **Exclude Similar** and **Avoid Repeated Characters**. With only digits enabled, request a length greater than the available pool and confirm the result contains unique digits and the app shows a length-cap warning.
3. Toggle visibility, copy from the output and history on localhost, and confirm the clipboard feedback appears. Generate more than ten entries, verify the history limit, and use **Clear History**.
4. Switch themes and reload. Confirm the theme persists, the history resets, and the controls remain usable at a narrow viewport.

## Limitations

- Strength and crack times are estimates based on the character pool, output length, and fixed guessing rates. With repeats allowed, the generator guarantees one character from each selected class, while the displayed entropy assumes independent draws from the full pool. With repeats disabled, it samples without replacement and may omit an enabled class.
- Masking and history blur only affect what is visible on screen. Copied values can persist in the system clipboard or clipboard history.
- The stylesheet requests Google Fonts when available. Password generation does not depend on internet access.

---

Crafted by **BakarCipher**  
[LinkedIn](https://www.linkedin.com/in/bakarcipher/)

© 2026 All Rights Reserved

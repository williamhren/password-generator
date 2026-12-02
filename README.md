# Random Password Generator

A desktop tool that builds cryptographically secure passwords, shows how strong they are, copies them to the clipboard, and keeps a searchable log of the passwords you copied.

Authors: William Hren and Swalpesh Kotalwar

![Main window](docs/images/main_generated.png)

## Features

- Passwords from Python's `secrets` module (never `random`).
- Length from 4 to 128 characters (default 16).
- Choose the character sets: lowercase, uppercase, digits, symbols (a pool of up to 88 characters).
- Strength shown as entropy in bits (length x log2 of the pool size), with a label and a colour bar.
- Copy asks what the password is for, copies it, and saves it to a log with the time.
- Logs window: newest first, search, copy, clear.
- A password that is already in the log is never generated again.

## Requirements

Python 3.12 with tkinter. No other packages.

## Run the program

macOS or Linux:

```bash
python3 password.py
```

Windows 11:

```
py -3.12 password.py
```

If Python says `No module named 'tkinter'`, see the troubleshooting table in the User Manual.

## Run the tests

```bash
python3 -m unittest -v test_password
```

58 tests (unit and integration). The window tests need a desktop session; on a machine with no screen use `xvfb-run -a python3 -m unittest -v test_password`. The tests use temporary files and never touch your real log.

## What is in this repository

| Path | What it is |
| --- | --- |
| `password.py` | The program |
| `test_password.py` | Automated tests |
| `docs/Project_Report.docx` | Project report (for the instructor) |
| `docs/User_Manual.docx` | How to use the program |
| `docs/Developer_Guide.docx` | How the code works and how to change it |
| `docs/images/` | Screenshots and diagrams used in the documents |

## A note on the log

`password_log.csv` is created next to `password.py` the first time you copy a password. It stores passwords in plain text, so anyone who can open the file can read them. It is listed in `.gitignore` so it is not uploaded. Use made-up passwords when you test, and click **Clear log** when you finish.

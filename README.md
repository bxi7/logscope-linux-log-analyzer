# LogScope

LogScope is a local Python command-line tool for summarizing common Linux authentication log events. It scans a text log for SSH login successes and failures, invalid SSH usernames, and `sudo` commands. It does not connect to a network or modify the source log.

## Run on Kali Linux

Python 3 is required. The tool uses only Python's standard library.

### 1. Download the project

```bash
git clone https://github.com/bxi7/logscope-linux-log-analyzer.git
cd logscope-linux-log-analyzer
```

### 2. See the available options

```bash
python3 logscope.py --help
```

### 3. Analyze the authentication log

```bash
sudo python3 logscope.py /var/log/auth.log
```

If your account can already read the log, you can omit `sudo`:

```bash
python3 logscope.py /var/log/auth.log
```

### 4. Save reports as JSON and CSV

```bash
sudo python3 logscope.py /var/log/auth.log --json-out report.json --csv-out events.csv
```

### 5. Analyze a journal export

```bash
sudo journalctl -u ssh --no-pager > ssh-log.txt
python3 logscope.py ssh-log.txt
```

The tool reads a text log and reports recognized events. It does not connect to a network or modify the source log.

## Output

- Event counts for SSH failures, invalid usernames, accepted SSH logins, and parsed `sudo` commands.
- The most frequent source IPs and targeted usernames among failed SSH events.
- The last ten recognized events in the terminal.
- Optional JSON summary and CSV event export.

LogScope reports matching lines as indicators for review. A high number of failed logins alone does not prove malicious activity; verify findings against the full system context.

## Current scope

The first version supports common OpenSSH and Debian-style syslog lines. Log formats vary between distributions and services, so unrecognized formats are skipped. The source log is only read; output files are created only when their options are provided.

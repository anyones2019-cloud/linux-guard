# Security

Linux Guard is a spare-time project maintained by one person.

## Reporting a problem

Please use the project's GitHub page:

- For something sensitive, use "Report a vulnerability" under the Security tab (private
  advisory). Please do not post details in a public issue first.
- For everything else, open an issue.

There is no other contact address yet. I will look at reports as soon as I can, but I cannot
promise a response time.

## Supported versions

Only the latest release gets fixes.

## What is in scope

- Linux Guard's own code: quarantine, cure/restore, the Downloads watch, the firewall scripts
  it runs as root, and the update logic.
- Mistakes that cause a clean file to be changed or deleted, or that run something with more
  rights than it should.

Problems in ClamAV, Qt, Python or the other bundled software should be reported to those
projects, although I am happy to hear about them so I can ship an updated build.

## Things to know

- The firewall step runs a generated shell script as root through `pkexec` or `sudo`, after
  you enter your password. The script is built from fixed text and a few values read from
  firewalld and NetworkManager (quoted). You can read exactly what it does in
  `src/linuxguard/firewall.py`.
- Quarantined files are scrambled and mode 000. That keeps them from running by accident. It is
  not encryption.

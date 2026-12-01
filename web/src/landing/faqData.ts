export const FAQ: [string, string][] = [
  [
    "Does it catch everything?",
    "No. Paddock is a tripwire, not a wall. It only catches things that read one of its decoys: a poisoned npm or pip package, a rogue AI agent, malware that sweeps for keys. Something that never touches a decoy will not trip it, so keep your other defences."
  ],
  [
    "What rights does it need?",
    "Root on macOS and Linux, Administrator on Windows. That is what lets it see which process opened a decoy, and name it along with its parents. Without those rights it falls back to a degraded mode that can notice a decoy was read but not who read it."
  ],
  [
    "Will it cause false alarms?",
    "Rarely. Backup tools, indexers and antivirus scans do read files, so Paddock ships with a built-in ignore list, starts with a 24-hour learning mode, and weighs severity by who the parent process is. A shell you typed into counts for less than a package script nobody asked for."
  ],
  [
    "Is it antivirus?",
    "No. It does not scan files, block anything or clean anything up. It plants decoys and tells you when something reads them, with the name of the process."
  ],
  [
    "Where does my data go?",
    "Nowhere. Everything stays on your machine and there is no telemetry. The only thing that ever leaves is an alert to a webhook, and only if you set one."
  ],
  [
    "What does it cost?",
    "Nothing. Paddock is free and open source under the Apache-2.0 license."
  ],
  [
    "How do I remove it?",
    "Run paddock disarm. It removes exactly the decoys it planted and nothing else, then you can uninstall the binary."
  ],
  [
    "What is coming in v2?",
    "A fake localhost world: decoy services that answer like the real thing and record what a thief does once they use a stolen decoy."
  ]
];

# YARA rules

EviForge runs every `.yar` file in this folder. To add your own rules without touching the program, put them in the `rules` folder inside the data folder, or point `EVIFORGE_YARA_RULES_DIR` at any other folder. Both are read as well.

Three `meta` fields decide what the analyst sees:

| Field | Example |
|---|---|
| `title` | `"A PHP web shell"` |
| `why` | `"The script runs whatever a visitor sends to it."` |
| `severity` | `"low"`, `"medium"`, `"high"` or `"critical"` |

A rule without them still works. Its own name becomes the title.

Fixed

- **`kyidentity put-back-records --check` can end well where an app isn't switched on for the Staff organisation.** Such an app may have Staff from its own setting, and no update names it there. The check now shows this on a line of its own and doesn't count it. Staff with the app switched off, every customer organisation and every person count as before.

A webhook instance now logs a warning when `RETRIES`, `RETRY_DELAY` or `TIMEOUT` cannot be read, for example a delay without a unit. It used the default without saying so.

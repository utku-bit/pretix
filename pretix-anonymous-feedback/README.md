# Anonymous feedback for pretix

Install this plugin into the Python environment running pretix with
`pip install ./pretix-anonymous-feedback` and restart pretix. Enable **Anonymous
feedback** in the event's plugin settings. The event navigation links to the
survey results and settings. The results page also links to the public survey.

Edit the five rating labels in **Feedback settings**. **Force Login** is off by
default. When enabled, pretix emails a one-time code to the order email address
if a ticket for that order has a successful entry check-in for this event.
The code expires after ten minutes. A verified address may submit one response.

The plugin stores responses and separate duplicate-check records for each event
under pretix's configured data directory. Include that directory in your
backup. Resetting feedback clears the event's responses and active codes.

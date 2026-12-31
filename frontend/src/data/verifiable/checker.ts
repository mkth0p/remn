/** The checker's script (src/verify), as the build writes it beside the application, to go into a signed report. */
export async function loadChecker(): Promise<string> {
  const r = await fetch('/verify.js', { cache: 'no-cache' })
  const text = r.ok ? await r.text() : ''
  // a server that answers an unknown address with the application's page
  if (!text || /^\s*<!doctype/i.test(text)) throw new Error('the page that goes with a signed report could not be read from this server: build the application again')
  return text
}

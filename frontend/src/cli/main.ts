/**
 * The entry of the built command line (`npm run build:cli`), started by backend/remn.py, which reads
 * the arguments, runs the REMN server beside it and passes the request here. The browser's part of
 * the environment has to exist before any module of the application loads, so the commands are
 * imported after it.
 */
import './environment'

// standard output holds results, or the protocol: a library that logs must not break either
console.log = console.info = console.debug = (...args: unknown[]) => console.error(...args)

const { run } = await import('./commands')
process.exitCode = await run(JSON.parse(process.env.REMN_CLI_REQUEST ?? '{}'))
// a timer of the application (a toast, a job's last seconds in the panel) does not hold the command
process.exit()

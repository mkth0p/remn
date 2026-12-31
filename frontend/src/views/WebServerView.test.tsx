// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { WebServerResult } from '../data/webserver'
import { defaultSettings, type Case } from '../db/schema'
import { useStore } from '../state/store'

const build = vi.fn()
vi.mock('../data/webserver', async (real) => ({ ...(await real<typeof import('../data/webserver')>()), buildWebServer: () => build(), loadWebServer: async () => null }))

import { WebServerView } from './WebServerView'

const T = Date.UTC(2026, 11, 10, 10)
const kase: Case = { id: 1, name: 'Lab', storage: 'browser', createdAt: 1, updatedAt: 1, settings: defaultSettings() }
const nothing: WebServerResult = { actions: [], files: [], pages: [], hosts: [], limits: [], stats: { requests: 0, requestsRead: 0, actions: 0, tied: 0, strong: 0, filesFound: 0, truncated: [] } }
const request = {
  id: 'event:1',
  ts: T,
  start: T,
  end: T + 999,
  durationKnown: true,
  method: 'GET',
  url: '/x.aspx?cmd=whoami',
  decodedUrl: '/x.aspx?cmd=whoami',
  status: '200',
  client: '198.51.100.7',
  forwardedFor: null,
  userAgent: null,
  findings: [],
  why: ['the request carries the command that ran: whoami'],
  confidence: 'strong' as const,
}
const action = {
  id: 'event:9',
  refs: ['event:9'],
  ts: T,
  host: 'web1',
  kind: 'process' as const,
  title: 'w3wp.exe started cmd.exe',
  detail: 'cmd /c whoami',
  routine: null,
  findings: [],
  then: [],
  inProgress: 1,
  requests: [request],
  verdict: 'GET /x.aspx led to this.',
  confidence: 'strong' as const,
}

beforeEach(() => {
  build.mockReset()
  useStore.setState({ currentCase: kase, view: 'webserver' })
})
afterEach(cleanup)

describe('the Web server page', () => {
  it('says what to import when the case holds no web log', async () => {
    build.mockResolvedValue(nothing)
    render(<WebServerView />)
    expect(await screen.findByText('No web server in this case')).toBeTruthy()
  })

  it('shows an action with the request that led to it and opens the records of both', async () => {
    const compiled = { ...action, id: 'event:8', refs: ['event:8'], title: 'w3wp.exe started csc.exe', routine: 'ASP.NET compiled a page' }
    build.mockResolvedValue({ ...nothing, actions: [action, compiled], stats: { ...nothing.stats, requests: 5, actions: 2, strong: 1 } })
    render(<WebServerView />)
    expect(await screen.findByText('the request carries the command that ran: whoami')).toBeTruthy()
    expect(screen.queryByText('w3wp.exe started csc.exe')).toBeNull()
    fireEvent.click(screen.getByRole('checkbox'))
    expect(screen.getByText('w3wp.exe started csc.exe')).toBeTruthy()
    fireEvent.click(screen.getByText('Open the records'))
    expect(useStore.getState().view).toBe('events')
    expect(useStore.getState().eventsFilter?.conditions?.[0]).toMatchObject({ field: 'id', value: [9, 1] })
  })

  it('says why when the build fails', async () => {
    build.mockRejectedValue(new Error('the store is busy'))
    render(<WebServerView />)
    expect(await screen.findByText('the store is busy')).toBeTruthy()
  })
})

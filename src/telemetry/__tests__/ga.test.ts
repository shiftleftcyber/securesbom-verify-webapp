import { describe, expect, it } from 'vitest'

import { needsConsent } from '../ga'

describe('needsConsent', () => {
  it.each([
    'America/Toronto',
    'America/Vancouver',
    'America/New_York',
    'America/Los_Angeles',
    'Asia/Tokyo',
    'Australia/Sydney',
  ])('shows only a notice in %s', (zone) => {
    expect(needsConsent(zone)).toBe(false)
  })

  it.each([
    'Europe/Berlin',
    'Europe/London',
    'Europe/Zurich',
    'Europe/Dublin',
    'Atlantic/Canary',
    'Atlantic/Reykjavik',
    'Asia/Nicosia',
    'Indian/Reunion',
    'America/Martinique',
  ])('asks for consent in %s', (zone) => {
    expect(needsConsent(zone)).toBe(true)
  })

  it('asks when the time zone is unknown', () => {
    expect(needsConsent('')).toBe(true)
  })
})

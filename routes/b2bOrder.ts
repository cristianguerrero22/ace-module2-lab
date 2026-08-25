/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function hasDangerousPattern (input: string): boolean {
  const dangerousPatterns = [
    /constructor/i,
    /prototype/i,
    /__proto__/i,
    /process/i,
    /require/i,
    /exec/i,
    /spawn/i,
    /Function/i,
    /global/i,
    /mainModule/i,
    /child_process/i,
    /import/i,
    /eval/i,
    /this/i,
    /Reflect/i,
    /Proxy/i,
    /Object/i,
    /Symbol/i,
    /String/i,
    /fromCharCode/i,
    /fromCodePoint/i,
    /join/i,
    /concat/i,
    /slice/i,
    /substr/i,
    /substring/i,
    /split/i,
    /apply/i,
    /call/i,
    /bind/i,
    /Buffer/i,
    /module/i,
    /exports/i,
    /setTimeout/i,
    /setInterval/i,
    /\\/, // backslash
    /`/, // backtick
    /([\w\]\)\'\"\`\{\}\,])\s*\[\s*[^\]]*[a-zA-Z][^\]]*\]/i // bracket property access with letters
  ]

  return dangerousPatterns.some(pattern => pattern.test(input))
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      
      if (hasDangerousPattern(orderLinesData)) {
        res.status(400)
        next(new Error('Invalid order lines data: security policy violation'))
        return
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}

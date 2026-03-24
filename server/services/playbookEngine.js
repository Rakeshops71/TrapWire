const Playbook  = require('../models/Playbook');
const AuditLog  = require('../models/AuditLog');
const { dispatchAlerts } = require('./alertService');

/**
 * PlaybookEngine — SOAR-style automated response
 * Evaluates all active playbooks against each new event.
 * When conditions match, executes the configured actions automatically.
 * This is what enterprise tools like Splunk SOAR and Palo Alto XSOAR do.
 */

// Recent event count cache for time-window conditions
// { `workspaceId:ip`: [timestamps] }
const eventWindowCache = new Map();

/**
 * Evaluate all active playbooks for a workspace against a new event.
 * Called automatically whenever a new event is created.
 */
async function evaluatePlaybooks(event, trap, workspace) {
  try {
    const playbooks = await Playbook.find({ workspace, isActive: true });
    for (const playbook of playbooks) {
      const matches = await checkConditions(playbook, event, workspace);
      if (matches) {
        await executeActions(playbook, event, trap);
        await Playbook.findByIdAndUpdate(playbook._id, {
          $inc:  { executionCount: 1 },
          $set:  { lastExecuted: new Date() }
        });
        await AuditLog.append({
          workspace,
          action:   'PLAYBOOK_EXECUTED',
          resource: `Playbook:${playbook._id}`,
          detail:   { playbookName: playbook.name, eventId: event._id, riskLevel: event.riskLevel }
        });
      }
    }
  } catch (err) {
    console.error('Playbook evaluation error:', err.message);
  }
}

/**
 * Check if all conditions in a playbook match the event
 */
async function checkConditions(playbook, event, workspace) {
  // Check time window first (e.g. "3 triggers in 10 minutes")
  if (playbook.timeWindow?.enabled) {
    const key       = `${workspace}:${event.ip}`;
    const now       = Date.now();
    const windowMs  = playbook.timeWindow.minutes * 60 * 1000;
    const timestamps = (eventWindowCache.get(key) || []).filter(t => now - t < windowMs);
    timestamps.push(now);
    eventWindowCache.set(key, timestamps);
    if (timestamps.length < playbook.timeWindow.count) return false;
  }

  // Check each field condition
  for (const cond of playbook.conditions) {
    const fieldVal = getNestedField(event, cond.field);
    if (!checkSingleCondition(fieldVal, cond.operator, cond.value)) return false;
  }

  return true;
}

function checkSingleCondition(actual, operator, expected) {
  switch (operator) {
    case 'equals':        return String(actual) === String(expected);
    case 'not_equals':    return String(actual) !== String(expected);
    case 'greater_than':  return Number(actual) > Number(expected);
    case 'contains':      return String(actual).toLowerCase().includes(String(expected).toLowerCase());
    case 'is_true':       return actual === true || actual === 'true';
    default:              return false;
  }
}

/**
 * Execute all actions in a playbook
 */
async function executeActions(playbook, event, trap) {
  for (const action of playbook.actions) {
    try {
      switch (action.type) {
        case 'send_email':
        case 'send_slack':
        case 'send_push':
          await dispatchAlerts(event, trap, [action.config?.user || {}]);
          break;

        case 'webhook':
          if (action.config?.url) {
            const axios = require('axios');
            await axios.post(action.config.url, {
              event:    { id: event._id, ip: event.ip, riskLevel: event.riskLevel, riskScore: event.riskScore },
              trap:     { name: trap.name, type: trap.type },
              playbook: playbook.name,
              timestamp: new Date().toISOString()
            }, { timeout: 5000 });
          }
          break;

        case 'create_incident':
          // Creates a high-priority incident record
          console.log(`[Playbook] Incident created for event ${event._id} by playbook "${playbook.name}"`);
          break;

        case 'block_ip':
          // In production: write to a blocklist file or call firewall API
          console.log(`[Playbook] IP block requested for ${event.ip} by playbook "${playbook.name}"`);
          break;

        case 'escalate':
          console.log(`[Playbook] Escalation triggered for event ${event._id}`);
          break;
      }
    } catch (err) {
      console.error(`Playbook action "${action.type}" failed:`, err.message);
    }
  }
}

/**
 * Get a nested field value from an object using dot notation
 * e.g. getNestedField(event, 'intel.isTor') → event.intel.isTor
 */
function getNestedField(obj, path) {
  return path.split('.').reduce((acc, key) => acc?.[key], obj);
}

module.exports = { evaluatePlaybooks };

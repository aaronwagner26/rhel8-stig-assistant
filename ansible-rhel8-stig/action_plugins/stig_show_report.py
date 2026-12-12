"""Display the grouped STIG report on the Ansible controller."""

import os
import re

from ansible import constants as config
from ansible.plugins.action import ActionBase
from ansible.utils import color


PALETTE = {'fixed': '92', 'satisfied': '94', 'skipped': '90',
           'review': '1;33', 'planned': '95'}
TOTAL_STYLES = {'Fixed': PALETTE['fixed'], 'Already satisfied': PALETTE['satisfied'],
                'Skipped': PALETTE['skipped'], 'Needs review': PALETTE['review'],
                'Would change': PALETTE['planned'], 'Total': '1'}
HOST_HEADINGS = ('Targets with results', 'No matching RHEL 8 checklist',
                 'No completed results', 'Reboot activation completed',
                 'Would need a reboot', 'Reboot pending')
CONTROLS = re.compile(r'[\x00-\x1f\x7f-\x9f]')


def mark(text, style):
    return '\033[' + style + 'm' + text + '\033[0m' if style and text else text


def format_line(line, bucket, preview):
    if line == 'Per-IP totals':
        return '\n' + mark(line, '1')
    if line.startswith(('STIG summary', 'Checklist preview')):
        return mark(line, '1')
    finding = re.match(r'^(\s*)(V-[0-9]+)(.*)$', line)
    if finding:
        indent, rule_id, rest = finding.groups()
        addresses, separator, result = rest.partition(' — ')
        if separator and not preview:
            status, divider, description = result.partition(' - ')
            return (indent + mark(rule_id, '1') + mark(addresses, '96') + separator
                    + mark(status, PALETTE.get(bucket)) + divider + description)
        return indent + mark(rule_id, '1') + rest
    label, separator, totals = line.partition(' — ')
    if preview:
        if label.startswith(('No selected Open findings', 'No matching checklist')):
            return mark(label, PALETTE['review']) + separator + mark(totals, '96')
        return mark(line, '96')
    if separator and totals.startswith(('Fixed:', 'No totals')):
        fields = [mark(field, TOTAL_STYLES.get(field.split(':', 1)[0], PALETTE['review']))
                  for field in totals.split(' | ')]
        return mark(label, '96') + separator + ' | '.join(fields)
    checklist = re.match(r'^(Checklist )(\[.*?\])( — .*)$', line)
    if checklist:
        return checklist[1] + mark(checklist[2], '96') + checklist[3]
    heading, separator, targets = line.partition(': ')
    if separator and heading in HOST_HEADINGS:
        style = '1' if heading in ('Targets with results', 'Reboot activation completed') else PALETTE['review']
        return mark(heading, style) + separator + mark(targets, '96')
    return line


class ActionModule(ActionBase):
    _requires_connection = False
    _supports_check_mode = True

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        report = self._task.args['report']
        lines = [CONTROLS.sub(' ', line) for line in report['lines']]
        result.update(changed=False, msg=lines)

        if config.DEFAULT_STDOUT_CALLBACK not in ('default', 'ansible.builtin.default'):
            # Structured stdout callbacks get a normal result event.
            result['_ansible_verbose_always'] = True
            return result

        # The default callback should print its normal one-line task status.
        # Other callbacks can still consume the plain report in the result.
        result['_ansible_verbose_override'] = True
        plain = '\n' + '\n'.join(lines) + '\n'
        no_color = os.environ.get('ANSIBLE_NOCOLOR', '').strip().lower() in ('1', 'true', 'yes', 'on')
        use_color = (self._task.args['use_color'] and color.ANSIBLE_COLOR
                     and not (no_color or config.ANSIBLE_NOCOLOR or os.environ.get('NO_COLOR')))
        if use_color:
            outcomes = report.get('outcomes', {})
            preview = report.get('preview', False)
            colored = [format_line(line, outcomes.get(str(index)), preview)
                       for index, line in enumerate(lines)]
            self._display.display('\n' + '\n'.join(colored) + '\n', screen_only=True)
            if config.DEFAULT_LOG_PATH:
                self._display.display(plain, log_only=True)
        else:
            self._display.display(plain)
        return result

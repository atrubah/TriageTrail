import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Box, Stack, Inline, Text, Badge, Button, ButtonGroup,
  SectionMessage, Spinner, Tag, TagGroup, Lozenge, ProgressBar, Link, xcss,
} from '@forge/react';
import { invoke } from '@forge/bridge';

const LEVELS = ['low', 'medium', 'high', 'critical'];
const levelAppearance = { low: 'added', medium: 'inprogress', high: 'removed', critical: 'removed' };

const cardStyle = xcss({
  backgroundColor: 'elevation.surface.raised',
  borderColor: 'color.border',
  borderWidth: 'border.width',
  borderStyle: 'solid',
  borderRadius: 'border.radius.200',
  padding: 'space.150',
});

const heroCardStyle = xcss({
  backgroundColor: 'color.background.accent.blue.subtlest',
  borderColor: 'color.border.accent.blue',
  borderWidth: 'border.width',
  borderStyle: 'solid',
  borderRadius: 'border.radius.200',
  padding: 'space.150',
});

const subCardStyle = xcss({
  backgroundColor: 'color.background.neutral.subtle',
  borderColor: 'color.border',
  borderWidth: 'border.width',
  borderStyle: 'solid',
  borderRadius: 'border.radius.100',
  padding: 'space.100',
});

function tagColor(indicator) {
  const val = String(indicator.value || '').toLowerCase();
  const tag = String(indicator.tag || '').toLowerCase();
  const type = String(indicator.type || '').toLowerCase();

  if (tag.includes('internal') || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(val)) {
    return 'grey';
  }
  if (type.includes('hash') || /^[a-f0-9]{32,64}$/.test(val)) {
    return 'purple';
  }
  if (type.includes('ip') || /^\d{1,3}(\.\d{1,3}){3}$/.test(val)) {
    return 'red';
  }
  if (type.includes('url') || type.includes('domain') || val.includes('http') || val.includes('.')) {
    return 'blue';
  }
  return 'standard';
}

function severityValue(score) {
  const n = Number(score) || 0;
  return Math.max(0.1, Math.min(1, n / 6));
}

function Brief({ brief, onSaved }) {
  const [choosing, setChoosing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(brief.savedDecision || null);

  const save = async (decision, level) => {
    setSaving(true);
    const res = await invoke('saveDecision', { decision, level });
    setSaving(false);
    if (res && res.ok) {
      setSaved(res.savedDecision);
      setChoosing(false);
      onSaved && onSaved();
    }
  };

  const indicatorCount = (brief.indicators && brief.indicators.length) || 0;
  const relatedCount = (brief.relatedWork && brief.relatedWork.items && brief.relatedWork.items.length) || 0;
  const level = brief.severity.level;
  const lozengeApp = level === 'low' ? 'success' : level === 'medium' ? 'inprogress' : 'removed';

  return (
    <Stack space="space.150">
      {/* Hero Summary Card */}
      <Box xcss={heroCardStyle}>
        <Stack space="space.100">
          <Inline spread="space-between" alignBlock="center">
            <Inline space="space.100" alignBlock="center">
              <Text weight="bold">TriageTrail Brief</Text>
              <Lozenge appearance={lozengeApp}>
                {level.toUpperCase()} · SCORE {brief.severity.score}
              </Lozenge>
            </Inline>
            <Inline space="space.075" alignBlock="center">
              <Badge appearance="primary">{indicatorCount}</Badge>
              <Text size="small">IOCs</Text>
              <Badge>{relatedCount}</Badge>
              <Text size="small">Linked</Text>
            </Inline>
          </Inline>
          <ProgressBar
            appearance={level === 'low' ? 'success' : 'default'}
            value={severityValue(brief.severity.score)}
          />
          <Text size="small">{brief.summary}</Text>
        </Stack>
      </Box>

      {/* Auditable Severity Breakdown */}
      <Box xcss={cardStyle}>
        <Stack space="space.100">
          <Inline spread="space-between" alignBlock="center">
            <Text weight="bold">Why this score?</Text>
            <Badge appearance={levelAppearance[level]}>{level.toUpperCase()}</Badge>
          </Inline>
          <Stack space="space.050">
            {brief.severity.reasons.map((r, i) => (
              <Text key={i} size="small">• {r}</Text>
            ))}
          </Stack>
        </Stack>
      </Box>

      {/* Indicators Card */}
      <Box xcss={cardStyle}>
        <Stack space="space.100">
          <Inline spread="space-between" alignBlock="center">
            <Text weight="bold">Indicators of Compromise</Text>
            <Lozenge>{indicatorCount} extracted</Lozenge>
          </Inline>
          {brief.indicators.length ? (
            <TagGroup>
              {brief.indicators.map((i, idx) => (
                <Tag
                  key={idx}
                  color={tagColor(i)}
                  text={`${i.value}${i.tag ? ` (${i.tag})` : ''}`}
                />
              ))}
            </TagGroup>
          ) : (
            <Text size="small">No indicators found in this alert.</Text>
          )}
        </Stack>
      </Box>

      {/* Related Work Card */}
      <Box xcss={cardStyle}>
        <Stack space="space.100">
          <Inline spread="space-between" alignBlock="center">
            <Text weight="bold">Related work</Text>
            <Lozenge appearance={relatedCount > 0 ? 'inprogress' : 'default'}>
              {relatedCount > 0 ? `${relatedCount} connected` : 'None'}
            </Lozenge>
          </Inline>
          {brief.relatedWork && brief.relatedWork.items && brief.relatedWork.items.length > 0 ? (
            <Stack space="space.075">
              {brief.relatedWork.items.map((item, idx) => (
                <Box key={idx} xcss={subCardStyle}>
                  <Stack space="space.025">
                    <Inline space="space.075" alignBlock="center">
                      {item.key ? (
                        <Link href={`/browse/${item.key}`}>{item.key}</Link>
                      ) : (
                        <Text weight="bold">{item.id}</Text>
                      )}
                      {item.relationship && <Lozenge>{item.relationship}</Lozenge>}
                      {item.status && <Lozenge appearance="inprogress">{item.status}</Lozenge>}
                    </Inline>
                    {item.summary && <Text size="small">{item.summary}</Text>}
                  </Stack>
                </Box>
              ))}
            </Stack>
          ) : (
            <Text size="small">No linked or related work items found.</Text>
          )}
        </Stack>
      </Box>

      {/* Historical Context Card */}
      <Box xcss={cardStyle}>
        <Stack space="space.100">
          <Text weight="bold">Historical Context</Text>
          {brief.history.length === 0 ? (
            <Text size="small">No external indicators to search.</Text>
          ) : (
            <Stack space="space.075">
              {brief.history.map((h, idx) => (
                <Box key={idx} xcss={subCardStyle}>
                  {h.error ? (
                    <Text size="small">{h.value}: history lookup failed.</Text>
                  ) : h.total === 0 ? (
                    <Inline spread="space-between" alignBlock="center">
                      <Text weight="bold" size="small">{h.value}</Text>
                      <Lozenge>First seen</Lozenge>
                    </Inline>
                  ) : (
                    <Stack space="space.050">
                      <Inline spread="space-between" alignBlock="center">
                        <Text weight="bold" size="small">{h.value}</Text>
                        <Text size="small">{h.total} prior incident(s)</Text>
                      </Inline>
                      <Inline space="space.050" alignBlock="center">
                        {h.truePositive > 0 && <Lozenge appearance="success">{h.truePositive} TP</Lozenge>}
                        {h.falsePositive > 0 && <Lozenge appearance="removed">{h.falsePositive} FP</Lozenge>}
                        {h.open > 0 && <Lozenge appearance="inprogress">{h.open} OPEN</Lozenge>}
                        {h.open && h.openKeys && (
                          <Text size="small">{h.openKeys.join(', ')}</Text>
                        )}
                      </Inline>
                      {h.lastHandledBy && (
                        <Text size="small">
                          Last handled by {h.lastHandledBy} in {h.lastHandledKey}
                        </Text>
                      )}
                    </Stack>
                  )}
                </Box>
              ))}
            </Stack>
          )}
        </Stack>
      </Box>

      {/* Analyst Governance Footer */}
      <Box xcss={cardStyle}>
        <Stack space="space.100">
          {brief.owner && (
            <Text size="small">
              <Text weight="bold">Suggested owner:</Text> {brief.owner.name} ({brief.owner.basis})
            </Text>
          )}
          <SectionMessage appearance="warning">
            <Text size="small">AI explains · Human decides. Every decision is saved for audit.</Text>
          </SectionMessage>

          {saved ? (
            <SectionMessage appearance="success">
              <Text size="small">
                Recorded: {saved.decision === 'accept' ? 'Accepted' : 'Overridden to'} {saved.level.toUpperCase()}.
              </Text>
            </SectionMessage>
          ) : choosing ? (
            <Stack space="space.075">
              <Text size="small" weight="bold">Select severity to record:</Text>
              <ButtonGroup>
                {LEVELS.map((l) => (
                  <Button key={l} onClick={() => save('override', l)} isDisabled={saving}>
                    {l.toUpperCase()}
                  </Button>
                ))}
                <Button onClick={() => setChoosing(false)} isDisabled={saving}>Cancel</Button>
              </ButtonGroup>
            </Stack>
          ) : (
            <ButtonGroup>
              <Button appearance="primary" isDisabled={saving} onClick={() => save('accept', level)}>
                Accept {level.toUpperCase()}
              </Button>
              <Button isDisabled={saving} onClick={() => setChoosing(true)}>Override</Button>
            </ButtonGroup>
          )}
        </Stack>
      </Box>
    </Stack>
  );
}

const App = () => {
  const [brief, setBrief] = useState(null);
  const [error, setError] = useState(null);

  const load = async () => {
    setError(null);
    const res = await invoke('getBrief');
    if (res && res.error) setError(res.error);
    else setBrief(res);
  };

  useEffect(() => {
    load();
  }, []);

  if (error) {
    return (
      <SectionMessage appearance="error">
        <Text>{error}</Text>
      </SectionMessage>
    );
  }
  if (!brief) {
    return (
      <Box padding="space.200">
        <Spinner size="small" />
      </Box>
    );
  }
  return (
    <Box padding="space.050">
      <Brief brief={brief} onSaved={load} />
    </Box>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);

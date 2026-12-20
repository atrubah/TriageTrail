import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Box, Stack, Inline, Text, Badge, Button, ButtonGroup,
  SectionMessage, Spinner, Tag, TagGroup,
} from '@forge/react';
import { invoke } from '@forge/bridge';

const LEVELS = ['low', 'medium', 'high', 'critical'];
const levelAppearance = { low: 'added', medium: 'inprogress', high: 'removed', critical: 'removed' };

function Brief({ brief, onSaved }) {
  const [choosing, setChoosing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(brief.savedDecision || null);

  const save = async (decision, level) => {
    setSaving(true);
    const res = await invoke('saveDecision', { decision, level });
    setSaving(false);
    if (res && res.ok) { setSaved(res.savedDecision); setChoosing(false); onSaved && onSaved(); }
  };

  return (
    <Stack space="space.200">
      <Text>{brief.summary}</Text>

      <Inline space="space.100" alignBlock="center">
        <Text weight="bold">Suggested severity:</Text>
        <Badge appearance={levelAppearance[brief.severity.level]}>{brief.severity.level.toUpperCase()}</Badge>
        <Text>(score {brief.severity.score})</Text>
      </Inline>
      <Stack space="space.050">
        {brief.severity.reasons.map((r, i) => <Text key={i}>{r}</Text>)}
      </Stack>

      <Text weight="bold">Indicators</Text>
      {brief.indicators.length ? (
        <TagGroup>
          {brief.indicators.map((i, idx) => (
            <Tag key={idx} text={`${i.value}${i.tag ? ` (${i.tag})` : ''}`} />
          ))}
        </TagGroup>
      ) : <Text>No indicators were found in this item's text.</Text>}

      <Text weight="bold">History</Text>
      {brief.history.length === 0 && <Text>No external indicators to search for.</Text>}
      {brief.history.map((h, idx) => (
        <Box key={idx} padding="space.100">
          {h.error ? (
            <Text>{h.value}: history lookup failed.</Text>
          ) : h.total === 0 ? (
            <Text>{h.value}: not seen in earlier incidents.</Text>
          ) : (
            <Text>
              {h.value}: {h.total} earlier incident(s), {h.truePositive} true positive, {h.falsePositive} false positive
              {h.open ? `, ${h.open} open (${h.openKeys.join(', ')})` : ''}
              {h.lastHandledBy ? `. Last handled by ${h.lastHandledBy} in ${h.lastHandledKey}.` : '.'}
            </Text>
          )}
        </Box>
      ))}

      {brief.owner && (
        <Text weight="bold">Suggested owner: {brief.owner.name} ({brief.owner.basis})</Text>
      )}

      {brief.notes.map((n, i) => <SectionMessage key={i} appearance="information"><Text>{n}</Text></SectionMessage>)}

      <SectionMessage appearance="warning">
        <Text>This is a suggestion only. The analyst decides.</Text>
      </SectionMessage>

      {saved ? (
        <SectionMessage appearance="success">
          <Text>Saved: {saved.decision === 'accept' ? 'Accepted' : 'Overridden to'} {saved.level.toUpperCase()}.</Text>
        </SectionMessage>
      ) : choosing ? (
        <Stack space="space.100">
          <Text>Choose the severity to record:</Text>
          <ButtonGroup>
            {LEVELS.map((l) => (
              <Button key={l} onClick={() => save('override', l)} isDisabled={saving}>{l}</Button>
            ))}
            <Button onClick={() => setChoosing(false)} isDisabled={saving}>Cancel</Button>
          </ButtonGroup>
        </Stack>
      ) : (
        <ButtonGroup>
          <Button appearance="primary" isDisabled={saving} onClick={() => save('accept', brief.severity.level)}>
            Accept {brief.severity.level.toUpperCase()}
          </Button>
          <Button isDisabled={saving} onClick={() => setChoosing(true)}>Override</Button>
        </ButtonGroup>
      )}
    </Stack>
  );
}

const App = () => {
  const [brief, setBrief] = useState(null);
  const [error, setError] = useState(null);

  const load = () => {
    setBrief(null);
    setError(null);
    invoke('getBrief').then((res) => {
      if (res && res.error) setError(res.error);
      else setBrief(res);
    });
  };

  useEffect(load, []);

  if (error) return <SectionMessage appearance="error"><Text>{error}</Text></SectionMessage>;
  if (!brief) return <Inline space="space.100" alignBlock="center"><Spinner size="small" /><Text>Loading triage brief...</Text></Inline>;
  return <Brief brief={brief} onSaved={load} />;
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);

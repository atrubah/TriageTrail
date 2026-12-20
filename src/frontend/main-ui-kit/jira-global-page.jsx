import React, { useState } from 'react';
import ForgeReconciler, {
  Box, Stack, Text, TextArea, Button, SectionMessage, Spinner, Link,
} from '@forge/react';
import { invoke } from '@forge/bridge';

const App = () => {
  const [text, setText] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const submit = async () => {
    if (!text.trim()) return;
    setSubmitting(true);
    setResult(null);
    setError(null);
    const res = await invoke('submitAlert', { text, projectKey: 'SOC' });
    setSubmitting(false);
    if (res && res.error) setError(res.error);
    else setResult(res);
  };

  return (
    <Box padding="space.200">
      <Stack space="space.200">
        <Text weight="bold">Paste a raw alert</Text>
        <Text>
          Paste alert text below (free text is fine; defanged indicators like hxxp:// or [.] are
          handled automatically). This creates an incident in the SOC incidents space with
          indicators extracted and ready for triage.
        </Text>
        <TextArea
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Beacon to hxxp://evil[.]example/path from 203.0.113.99..."
          rows={8}
          isDisabled={submitting}
        />
        <Button appearance="primary" onClick={submit} isDisabled={submitting || !text.trim()}>
          {submitting ? 'Creating...' : 'Create incident'}
        </Button>

        {submitting && (
          <Box>
            <Spinner size="small" />
          </Box>
        )}

        {result && (
          <SectionMessage appearance="success">
            <Text>
              Created <Link href={`/browse/${result.key}`}>{result.key}</Link> with{' '}
              {result.indicators} indicator(s) found. Open it to see the triage brief.
            </Text>
          </SectionMessage>
        )}

        {error && (
          <SectionMessage appearance="error">
            <Text>{error}</Text>
          </SectionMessage>
        )}
      </Stack>
    </Box>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);

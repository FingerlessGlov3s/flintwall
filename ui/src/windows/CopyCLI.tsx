import { useState } from 'react';
import { App, Button, Modal } from 'antd';
import { CodeOutlined } from '@ant-design/icons';
import { t } from '../i18n';
import { Text } from '../text/Text';

// Copy as CLI (06-webui.md): the commands, shown so they can be read and copied, and put on the clipboard. This
// is how UI skills become CLI skills.
export function CopyCLI({ lines, disabled }: { lines: () => string[]; disabled?: boolean }) {
  const { message } = App.useApp();
  const [text, setText] = useState<string | null>(null);
  const open = async () => {
    const s = lines().join('\n');
    setText(s);
    try {
      await navigator.clipboard.writeText(s);
      message.success(t('cli.copied'));
    } catch {
      // A browser that refuses the clipboard still shows the text, selectable.
    }
  };
  return (
    <>
      <Button size="small" icon={<CodeOutlined />} disabled={disabled} onClick={() => void open()} data-testid="copy-cli">
        {t('cli.copy')}
      </Button>
      {text !== null && (
        <Modal open title={t('cli.title')} onCancel={() => setText(null)} footer={null} width={720}>
          <pre className="fw-lines fw-cli" data-testid="cli-text">
            {text ? <Text value={text} /> : t('cli.nothing')}
          </pre>
        </Modal>
      )}
    </>
  );
}

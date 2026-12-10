import { useState } from 'react';
import {
  Alert, App as AntApp, Badge, Button, Checkbox, Collapse, DatePicker, Drawer, Dropdown, Form, Input, Modal, Popconfirm, Progress,
  Select, Spin, Switch, Tabs, Tag, Tooltip, Tree, Typography, message, notification,
} from 'antd';

// Everything the spec needs beyond the table. Under a strict CSP each of these
// is its own question, because each may inject or measure styles differently.
export default function AntdProbe() {
  const [modal, setModal] = useState(false);
  const [drawer, setDrawer] = useState(false);
  const [msg, msgHolder] = message.useMessage();
  const [note, noteHolder] = notification.useNotification();
  const [autosize, setAutosize] = useState(false);
  return (
    <AntApp className="fw-probe">
      <div className="fw-probe-marker" data-testid="probe" />
      {msgHolder}
      {noteHolder}
      {/* Kept apart, because it calls setAttribute on style, and the policy refuses it. */}
      <Button data-testid="p-bad-autosize" onClick={() => setAutosize(true)}>TextArea autoSize</Button>
      {autosize && <Input.TextArea data-testid="p-autosize" autoSize style={{ width: 150 }} defaultValue="Auto-sized" />}
      <Button type="primary" data-testid="p-modal" onClick={() => setModal(true)}>Modal</Button>
      <Button data-testid="p-drawer" onClick={() => setDrawer(true)}>Drawer</Button>
      <Button data-testid="p-message" onClick={() => msg.info('Commit #124 applied')}>Message</Button>
      <Button data-testid="p-notify" onClick={() => note.info({ title: 'Safe mode', description: 'Reverted after 60 s' })}>Notify</Button>
      <Popconfirm title="Kill 12 connections?"><Button data-testid="p-popconfirm" danger>Popconfirm</Button></Popconfirm>
      <Tooltip title="A assured, R seen reply"><Button data-testid="p-tooltip">Tooltip</Button></Tooltip>
      <Dropdown menu={{ items: [{ key: 'a', label: 'Include value' }, { key: 'b', label: 'Exclude value' }] }} trigger={['click']}>
        <Button data-testid="p-dropdown">Dropdown</Button>
      </Dropdown>
      <Select data-testid="p-select" style={{ width: 140 }} defaultValue="TRUST" options={[{ value: 'TRUST', label: 'TRUST' }, { value: 'DMZ', label: 'DMZ' }]} />
      <DatePicker data-testid="p-date" />
      <Input style={{ width: 150 }} placeholder="Text" />
      <Input.TextArea data-testid="p-textarea" rows={2} style={{ width: 150 }} defaultValue="Fixed rows" />
      <Switch defaultChecked />
      <Checkbox defaultChecked>Enabled</Checkbox>
      <Tag color="blue">managed</Tag>
      <Badge count={2}><Button>Alarms</Button></Badge>
      <Spin size="small" />
      <Progress percent={41} size="small" style={{ width: 120 }} />
      <Alert type="warning" title="Errors rising on ether1" showIcon style={{ width: '100%' }} />
      <Tabs data-testid="p-tabs" style={{ width: 320 }} items={[{ key: 'g', label: 'General', children: 'General tab' }, { key: 's', label: 'Status', children: 'Status tab' }, { key: 't', label: 'Traffic', children: 'Traffic tab' }]} />
      <Collapse data-testid="p-collapse" style={{ width: 240 }} items={[{ key: 'a', label: 'Advanced', children: 'Hidden until opened' }]} />
      <Tree data-testid="p-tree" defaultExpandAll treeData={[{ key: 'fw', title: 'Firewall', children: [{ key: 'z', title: 'Zones' }, { key: 'r', title: 'Rules' }] }]} />
      <Form layout="inline" style={{ width: '100%' }}>
        <Form.Item label="MTU" required><Input defaultValue="1500" style={{ width: 80 }} /></Form.Item>
        <Form.Item label="Name"><Input defaultValue="ether1" style={{ width: 100 }} /></Form.Item>
      </Form>
      <Typography.Paragraph data-testid="p-ellipsis" ellipsis={{ rows: 1 }} style={{ width: 200, marginBottom: 0 }}>
        A long comment that needs to be clipped by a measuring ellipsis in a narrow column.
      </Typography.Paragraph>
      <Modal title="Commit" open={modal} onOk={() => setModal(false)} onCancel={() => setModal(false)}>Commit 3 pending changes?</Modal>
      <Drawer title="Details" open={drawer} onClose={() => setDrawer(false)}>Event details</Drawer>
    </AntApp>
  );
}

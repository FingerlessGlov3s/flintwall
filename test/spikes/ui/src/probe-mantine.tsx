import { useState } from 'react';
import {
  Accordion, Alert, Badge, Button, Checkbox, Drawer, Flex, Grid, Menu, Modal, Popover, Progress, Select, SimpleGrid, Switch, Tabs, TextInput, Textarea, Tooltip, Tree,
} from '@mantine/core';

// The same questions as the Ant Design probe. Grid, SimpleGrid and Flex are
// here because they use InlineStyles, which writes a <style> element.
export default function MantineProbe() {
  const [modal, setModal] = useState(false);
  const [drawer, setDrawer] = useState(false);
  const [lockedModal, setLockedModal] = useState(false);
  const [responsive, setResponsive] = useState(false);
  const [fixed, setFixed] = useState(false);
  return (
    <div className="fw-probe" data-testid="probe">
      <Button size="xs" data-testid="p-modal" onClick={() => setModal(true)}>Modal</Button>
      <Button size="xs" data-testid="p-drawer" onClick={() => setDrawer(true)}>Drawer</Button>
      <Popover><Popover.Target><Button size="xs" data-testid="p-popconfirm" color="red">Popover</Button></Popover.Target><Popover.Dropdown>Kill 12 connections?</Popover.Dropdown></Popover>
      <Tooltip label="A assured, R seen reply"><Button size="xs" data-testid="p-tooltip">Tooltip</Button></Tooltip>
      <Menu><Menu.Target><Button size="xs" data-testid="p-dropdown">Dropdown</Button></Menu.Target><Menu.Dropdown><Menu.Item>Include value</Menu.Item><Menu.Item>Exclude value</Menu.Item></Menu.Dropdown></Menu>
      <Select size="xs" data-testid="p-select" w={140} defaultValue="TRUST" data={['TRUST', 'DMZ']} />
      <TextInput size="xs" w={150} placeholder="Text" />
      <Textarea size="xs" data-testid="p-textarea" autosize w={150} defaultValue="Auto-sized" />
      <Switch size="xs" defaultChecked />
      <Checkbox size="xs" defaultChecked label="Enabled" />
      <Badge size="xs">managed</Badge>
      <Progress value={41} w={120} />
      <Alert color="yellow" title="Errors rising on ether1" w="100%" />
      <Tabs data-testid="p-tabs" defaultValue="g" w={320}>
        <Tabs.List><Tabs.Tab value="g">General</Tabs.Tab><Tabs.Tab value="s">Status</Tabs.Tab></Tabs.List>
        <Tabs.Panel value="g">General tab</Tabs.Panel>
        <Tabs.Panel value="s">Status tab</Tabs.Panel>
      </Tabs>
      <Accordion data-testid="p-collapse" w={240}><Accordion.Item value="a"><Accordion.Control>Advanced</Accordion.Control><Accordion.Panel>Hidden until opened</Accordion.Panel></Accordion.Item></Accordion>
      <Tree data-testid="p-tree" data={[{ value: 'fw', label: 'Firewall', children: [{ value: 'z', label: 'Zones' }, { value: 'r', label: 'Rules' }] }]} />
      {/* Each of these is kept apart, so the probe can say which one breaks the policy. */}
      <Button size="xs" variant="default" data-testid="p-bad-lock" onClick={() => setLockedModal(true)}>Modal with scroll lock</Button>
      <Button size="xs" variant="default" data-testid="p-bad-responsive" onClick={() => setResponsive(true)}>Responsive layout</Button>
      <Button size="xs" variant="default" data-testid="p-bad-fixed" onClick={() => setFixed(true)}>Fixed layout</Button>
      {responsive && (
        <div style={{ width: '100%' }}>
          <Grid><Grid.Col span={{ base: 12, md: 6 }}>Grid column</Grid.Col><Grid.Col span={{ base: 12, md: 6 }}>Grid column</Grid.Col></Grid>
          <SimpleGrid cols={{ base: 1, md: 2 }}><div>Simple grid</div><div>Simple grid</div></SimpleGrid>
          <Flex gap={{ base: 'xs', md: 'md' }}><span>Flex</span><span>Flex</span></Flex>
        </div>
      )}
      {fixed && (
        <div style={{ width: '100%' }}>
          <Grid><Grid.Col span={6}>Grid column</Grid.Col><Grid.Col span={6}>Grid column</Grid.Col></Grid>
          <SimpleGrid cols={2}><div>Simple grid</div><div>Simple grid</div></SimpleGrid>
          <Flex gap="md"><span>Flex</span><span>Flex</span></Flex>
        </div>
      )}
      {/* lockScroll: react-remove-scroll writes a <style> element, and the body never scrolls here. */}
      <Modal title="Commit" lockScroll={false} opened={modal} onClose={() => setModal(false)}>Commit 3 pending changes?</Modal>
      <Modal title="Locked" opened={lockedModal} onClose={() => setLockedModal(false)}>Scroll locked</Modal>
      <Drawer title="Details" lockScroll={false} position="right" opened={drawer} onClose={() => setDrawer(false)}>Event details</Drawer>
    </div>
  );
}

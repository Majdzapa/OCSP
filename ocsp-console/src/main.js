import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { MantineProvider, localStorageColorSchemeManager } from '@mantine/core';
import '@mantine/core/styles.css';
import App from './App';
import { mantineTheme } from './theme/mantineTheme';
import './index.css';

const colorSchemeManager = localStorageColorSchemeManager({
    key: 'ocsp-color-scheme',
});

const routerBase = (import.meta.env.BASE_URL || '/console/').replace(/\/$/, '');

ReactDOM.createRoot(document.getElementById('root')).render(
    <React.StrictMode>
        <BrowserRouter basename={routerBase}>
            <MantineProvider
                theme={mantineTheme}
                colorSchemeManager={colorSchemeManager}
                defaultColorScheme="dark"
            >
                <App />
            </MantineProvider>
        </BrowserRouter>
    </React.StrictMode>
);

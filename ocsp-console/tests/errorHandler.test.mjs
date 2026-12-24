import test from 'node:test';
import assert from 'node:assert/strict';
import { extractApiErrorMessage } from '../src/api/errorHandler.js';

test('extractApiErrorMessage extracts backend error field', () => {
    assert.equal(
        extractApiErrorMessage({ response: { data: { error: 'Keycloak manages users' } } }),
        'Keycloak manages users'
    );
});

test('extractApiErrorMessage extracts backend message or string body', () => {
    assert.equal(
        extractApiErrorMessage({ response: { data: { message: 'Invalid PIN' } } }),
        'Invalid PIN'
    );
    assert.equal(
        extractApiErrorMessage({ response: { data: 'Plain text failure' } }),
        'Plain text failure'
    );
});

test('extractApiErrorMessage falls back to Error.message and default fallback', () => {
    assert.equal(extractApiErrorMessage(new Error('Network down')), 'Network down');
    assert.equal(extractApiErrorMessage(null, 'Default fallback'), 'Default fallback');
});


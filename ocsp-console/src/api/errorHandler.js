/**
 * Centralized API error message extraction for Axios / Spring Boot responses.
 */
export function extractApiErrorMessage(err, fallback = 'An unexpected error occurred') {
    if (!err) {
        return fallback;
    }
    const data = err.response?.data;
    if (typeof data === 'string' && data.trim()) {
        return data.trim();
    }
    if (data && typeof data === 'object') {
        if (typeof data.error === 'string' && data.error.trim()) {
            return data.error.trim();
        }
        if (typeof data.message === 'string' && data.message.trim()) {
            return data.message.trim();
        }
        if (typeof data.detail === 'string' && data.detail.trim()) {
            return data.detail.trim();
        }
    }
    if (err instanceof Error && err.message) {
        return err.message;
    }
    return fallback;
}


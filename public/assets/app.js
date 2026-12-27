/* Shared UI helpers. */
var WgPortal = (function ($) {
    'use strict';

    function csrf() {
        return $('meta[name="csrf-token"]').attr('content');
    }

    function url(path) {
        var base = $('meta[name="base-url"]').attr('content') || '/';

        return base.replace(/\/+$/, '') + '/' + path.replace(/^\/+/, '');
    }

    $(function () {
        // Forms/buttons with data-confirm ask before submitting.
        $(document).on('submit', 'form[data-confirm]', function (event) {
            if (!window.confirm($(this).data('confirm'))) {
                event.preventDefault();
            }
        });

        // Copy text from a target element to the clipboard.
        $(document).on('click', '[data-copy]', function () {
            var $button = $(this);
            var text = $($button.data('copy')).text();
            var original = $button.text();

            if (navigator.clipboard) {
                navigator.clipboard.writeText(text).then(function () {
                    $button.text($button.data('copied') || 'OK');
                    window.setTimeout(function () {
                        $button.text(original);
                    }, 1500);
                });
            }
        });

        // Toggle visibility of an element.
        $(document).on('click', '[data-toggle]', function () {
            $($(this).data('toggle')).toggleClass('hidden');
        });

        // Client-side filter for tables: <input data-filter="#table-id">.
        $(document).on('input', 'input[data-filter]', function () {
            var needle = $(this).val().toLowerCase();

            $($(this).data('filter')).find('tbody tr').each(function () {
                var $row = $(this);
                $row.toggle($row.text().toLowerCase().indexOf(needle) !== -1);
            });
        });

        // Auto-submit selects marked with data-autosubmit.
        $(document).on('change', 'select[data-autosubmit]', function () {
            $(this).closest('form').trigger('submit');
        });

        // <x data-show-when="#select" data-show-value="v">: only shown while
        // the select has that value (e.g. the port field for a new server).
        function updateConditional() {
            $('[data-show-when]').each(function () {
                var $field = $(this);
                var visible = $($field.data('show-when')).val() === String($field.data('show-value'));

                $field.toggleClass('hidden', !visible);
                $field.find('input').prop('disabled', !visible);
            });
        }

        $(document).on('change', 'select', updateConditional);
        updateConditional();
    });

    return {
        csrf: csrf,
        url: url
    };
}(jQuery));

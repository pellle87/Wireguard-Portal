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

        // Suggestions while typing:
        //   <input data-autocomplete='[{"value": "...", "label": "...", "detail": "..."}]'
        //          data-target="#hidden-input">
        // Choosing a suggestion fills in the label and puts its value in the
        // hidden target (if any). Typing something else clears the target.
        function autocompleteList($input) {
            var $list = $input.siblings('ul.autocomplete');

            if ($list.length === 0) {
                $list = $('<ul class="autocomplete hidden" role="listbox"></ul>').insertAfter($input);
            }

            return $list;
        }

        function autocompleteChoose($input, item) {
            var target = $input.data('target');

            $input.val(target ? item.label : item.value);

            if (target) {
                $(target).val(item.value);
            }

            autocompleteList($input).addClass('hidden').empty();
        }

        function autocompleteRender($input) {
            var items = $input.data('autocomplete') || [];
            var query = $.trim($input.val()).toLowerCase();
            var $list = autocompleteList($input);
            var matches = [];

            $.each(items, function (index, item) {
                var text = (item.label + ' ' + (item.detail || '') + ' ' + item.value).toLowerCase();

                if (matches.length < 8 && text.indexOf(query) !== -1) {
                    matches.push(item);
                }
            });

            $list.empty();

            $.each(matches, function (index, item) {
                var $item = $('<li role="option"></li>').data('item', item);

                $('<span class="autocomplete-label"></span>').text(item.label).appendTo($item);

                if (item.detail) {
                    $('<span class="autocomplete-detail"></span>').text(item.detail).appendTo($item);
                }

                $list.append($item);
            });

            $list.toggleClass('hidden', matches.length === 0);
        }

        $(document).on('input focus', 'input[data-autocomplete]', function (event) {
            var $input = $(this);

            if (event.type === 'input' && $input.data('target')) {
                $($input.data('target')).val('');
            }

            autocompleteRender($input);
        });

        $(document).on('keydown', 'input[data-autocomplete]', function (event) {
            var $input = $(this);
            var $list = autocompleteList($input);
            var $items = $list.children('li');
            var $active = $items.filter('.active');
            var index = $items.index($active);

            if ($list.hasClass('hidden') || $items.length === 0) {
                return;
            }

            if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
                event.preventDefault();
                index = event.key === 'ArrowDown' ? index + 1 : index - 1;
                index = (index + $items.length) % $items.length;
                $items.removeClass('active').eq(index).addClass('active');
            } else if (event.key === 'Enter' && $active.length) {
                event.preventDefault();
                autocompleteChoose($input, $active.data('item'));
            } else if (event.key === 'Escape') {
                $list.addClass('hidden');
            }
        });

        // mousedown (not click) so the choice happens before the input loses focus.
        $(document).on('mousedown', 'ul.autocomplete li', function (event) {
            var $input = $(this).closest('ul').siblings('input[data-autocomplete]');

            event.preventDefault();
            autocompleteChoose($input, $(this).data('item'));
        });

        $(document).on('blur', 'input[data-autocomplete]', function () {
            autocompleteList($(this)).addClass('hidden');
        });
    });

    return {
        csrf: csrf,
        url: url
    };
}(jQuery));
